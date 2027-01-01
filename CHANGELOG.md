# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added (Psiphon + Riseup egress)

- Psiphon provider (`psiphon.py`) with pinned GPL-3.0 tunnel-core binary in the
  devcontainer, public client bootstrap config, loopback signed server-list
  mirror, DNS-resolver workaround, per-region SOCKS engine, real exit-country
  verification and exponential failure recovery.
- Riseup provider (`riseup.py`) using the public anonymous EIP/cert/CA API,
  grouped country gateways, existing isolated OpenVPN/SlotEngine probing, and
  real exit-country verification with transient-vs-mismatch ban handling.
- Provider nodes (`psiphon-*`, `riseup-*`) integrated into enhanced inbounds,
  nginx public paths, per-egress srv.us hostnames, domain+IP links, metadata and
  subscriptions with labels including tunnel + full country + provider +
  protocol (+ `-IP`).
- High-index enhanced port range (16000+) with collision checks avoiding the
  public proxy ports 11500-11502.
- Multi-endpoint SOCKS geo verification (`geo.py`) with endpoint fallback.

### Added (dynamic multi-country + IP links)

- Dynamic VPN Gate country catalog: every country currently available in the
  live API is discovered automatically with canonical full country names;
  hardcoded country lists and the three-slot cap are removed.
- Persistent slot allocation (`slots.json`) preserving existing JP/AU/KR
  identities while assigning stable indices/ports/credentials to new countries.
- Daemon catalog reconciliation: new countries start automatically, missing or
  zero-candidate countries are retired and removed atomically from all link
  files, manifests, provider artifacts and subscription payloads.
- Both exposure paths for every healthy country: shared srv.us-served
  subscription entries and individual per-country srv.us hostname/tunnel links.
- Canonical labels with tunnel provider, full country name and protocol
  (`srvus - United States - VLESS-WS-TLS`), with `-IP` suffix for IP variants.
- Clean-IP scanner (`ipscan.py`): startup + 30s background scan of every public
  domain, TLS SNI/Host validation, HTTP/2 fallback for gRPC hosts, backup
  promotion and automatic link/subscription refresh.
- IP variant links published alongside domain links in the same subscription
  views, provider files and `ALL-LINKS.txt`, with existing tokens/URLs stable.
- Provider provisioning exponential backoff for transient failures (e.g.
  cloudflared HTTP 429).
- Psiphon and Riseup public providers implemented and documented in
  `docs/PSIPHON.md` and `docs/RISEUP.md` (superseding the initial spike).
- Repository renamed to `g2ray-vpn-gate`; docs, README, descriptions and
  structure cleaned up.

### Added

- Unified auto-starting stack: `bootstrap.sh` runs on `postStartCommand` and
  `postAttachCommand`, starts a locked guardian that keeps one supervisor
  alive, the supervisor restarts the Python daemon if it exits, and a cron
  guard restores the guardian if it ever stops.
- `jq` and `shellcheck` in the devcontainer image so lint runs consistently
  inside Codespaces and CI.
- Per-node persisted credentials and direct links for the direct node plus
  independent country slots.
- Pure raw-line `ALL-LINKS.txt` handoff file (mode `600`): direct link first,
  then only fresh `HEALTHY` slots; comments, headers and blank lines removed.
- Stable country slot set `JP,KR,AU` with per-slot isolated namespaces, veths,
  NAT, OpenVPN, UDP-capable SOCKS, keys, hostnames and VLESS paths.
- Process-group cleanup for tunnels and Xray, and atomic config validation for
  the direct node.
- Private per-view V2Ray subscription endpoints at `/sub/<token>` on the
  existing srv.us HTTP hostname (aggregate plus per-provider persisted tokens,
  padded Base64 payloads updated atomically, `no-store`/advisory update
  headers, per-path rate limiting, suppressed token logging, `404` for empty
  views, and a mode-600 gitignored `SUBSCRIPTION-URL.txt`). Added
  `make enhanced-subscription-url` (with optional `SUB_ROTATE=<view>`), status
  readiness reporting, verification checks, and operations documentation.

### Removed

- Legacy residential VPN Gate node, its nginx WebSocket demultiplexer,
  two-node verifier logic and legacy opt-in `bootstrap-multi.sh` entry point.
- Legacy `VLESS-LINK.txt` and `SLOT-LINKS.txt` generated file formats.

### Changed

- `make verify` now checks the direct node and every configured slot over the
  public srv.us endpoints; `make stop` halts the guardian/supervisor chain and
  the entire stack.
- `make lint` compiles the package and tests with warnings treated as errors.
- The cron guard inherits custom lock paths and is rewritten only when its
  managed content changes.
- Documentation, CI/issue templates and repository layout updated for the
  direct-node plus slot architecture.

## [0.2.0] - 2026-12-15

### Added

- Dual-egress design: one srv.us tunnel serves a direct node and a residential
  node on separate WebSocket paths.
- Xray routing that maps each inbound tag to `freedom` or the namespace SOCKS
  outbound.
- UDP-capable Xray SOCKS server inside the `vpngate` namespace.
- `verify.sh` end-to-end checks for both exits, UDP DNS and latency probes.
- Public-endpoint watchdog with automatic tunnel restart.
- Docs, CI, issue and pull-request templates, and repository metadata.

### Changed

- The devcontainer image installs nginx for path demultiplexing.
- Supervisors use flock files as the source of truth instead of process names.

### Fixed

- Stale `/run/netns/vpngate` entries after a container restart.
- Orphaned SOCKS processes from a previous namespace being treated as live.
- Supervisor locks surviving a killed supervisor through inherited file
  descriptors.

## [0.1.0] - 2026-12-14

### Added

- Initial one-click srv.us VLESS node for GitHub Codespaces.
- VPN Gate namespace, OpenVPN tunnel and server rotation.
