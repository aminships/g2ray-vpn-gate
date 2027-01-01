# g2ray-vpn-gate

[![CI](https://github.com/aminships/g2ray-vpn-gate/actions/workflows/ci.yml/badge.svg)](https://github.com/aminships/g2ray-vpn-gate/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A self-starting, self-healing multi-country VPN Gate egress stack for GitHub
Codespaces. One privileged devcontainer runs a direct VLESS node plus an
isolated country slot for **every country currently available on VPN Gate**,
publishes each node through multiple transports and public tunnels, and
maintains domain + IP subscription links automatically.

## What it does

- **Dynamic country discovery.** Countries are never hardcoded. The daemon
  reads the live VPN Gate API snapshot, builds a country catalog with canonical
  full country names, allocates a persistent slot identity for every available
  country, and removes a country's links as soon as it disappears or has no
  working relay.
- **Both exposure paths for every country.** Every healthy country appears in
  the shared `srv.us`-served subscription (with all supported protocols and
  tunnels) and also gets its own persistent per-country `srv.us` hostname and
  legacy link in `ALL-LINKS.txt`.
- **Best-relay selection.** Each slot keeps running the measured relay
  selection engine: TCP reachability, real OpenVPN handshake, timed transfer,
  score, cached failover, expiring bans, continuous health checks, challenger
  promotion, and fail-closed behavior.
- **Full protocol/tunnel matrix.** Every node gets the local enhanced
  transports and every public tunnel/provider combination that is tested and
  supported. Links are labeled with the tunnel, full country name, and
  protocol/transport.
- **IP links alongside domain links.** At startup and during monitoring, every
  public domain used by a link is scanned for clean IPs (TCP + TLS
  SNI/Host verification + HTTP health check). Verified IP variants are added to
  the same subscription and provider files next to the unchanged domain links.
- **Automatic recovery.** Guardian, supervisor, daemon, provider health probes,
  exponential provider backoff, clean-IP health/failover, relay failover, and a
  cron guard keep the stack alive across process death and transient outages.
- **Psiphon and Riseup egress providers.** Psiphon runs one process per
  verified region using public client bootstrap values and a loopback server
  list mirror; Riseup uses its public anonymous EIP/certificate API through the
  existing isolated OpenVPN namespace engine. Both publish verified egresses
  through the same protocols, tunnels, labels, IP variants and subscriptions.
  See [docs/PSIPHON.md](docs/PSIPHON.md) and [docs/RISEUP.md](docs/RISEUP.md).

## Nodes and labels

| Node | Egress path | Public exposure |
| --- | --- | --- |
| Direct | Codespace datacenter (`freedom` outbound) | Dedicated `srv.us` hostname + shared ingress |
| Each VPN Gate country | Isolated namespace → OpenVPN → relay in that country | Shared `srv.us` subscription + dedicated per-country `srv.us` hostname |
| Each verified Psiphon region | Local `psiphon-tunnel-core` SOCKS per region | Shared `srv.us` subscription + dedicated per-egress `srv.us` hostname |
| Each verified Riseup country gateway | Isolated namespace → OpenVPN → Riseup gateway | Shared `srv.us` subscription + dedicated per-egress `srv.us` hostname |

Labels identify everything needed to choose a link:

```text
srvus - United States - VLESS-WS-TLS
srvus - United States - VLESS-WS-TLS-IP
cloudflared - Japan - VLESS-HTTPUpgrade-TLS
tunnlgg - South Korea - VLESS-XHTTP-TLS-IP
srvus - United States - Psiphon - VLESS-WS-TLS
srvus - France - Riseup - VLESS-WS-TLS-IP
local - Direct - VLESS-REALITY
srvus - Japan - VLESS-WS-TLS          # legacy per-country hostname
```

## Protocol and tunnel matrix

| Exposure | Supported protocols/transports |
| --- | --- |
| Local enhanced stack | `ws-tls`, `grpc-tls`, `httpupgrade-tls`, `reality` (or `vision-tls` fallback), `xhttp-tls`, and `quic` when `xray run -test` accepts it |
| Public `srv.us` | `ws-tls`, `grpc-tls`, `httpupgrade-tls`, `xhttp-tls` |
| Public `cloudflared` quick | `ws-tls`, `httpupgrade-tls` |
| Public `tunnl.gg` | `xhttp-tls` |
| Legacy per-country hostname | VLESS WebSocket TLS over its own `srv.us` hostname |

Each active node gets **every supported protocol across every supported
tunnel**, plus a matching IP variant for every link whose domain has a verified
clean IP. Unsupported protocol/tunnel pairs have a documented reason in
manifests and metadata; no pair is removed without test evidence.

## Subscription and handoff files

All generated files are mode `600` and gitignored because they contain live
credentials/links.

| File | Contents |
| --- | --- |
| `ALL-LINKS.txt` | Direct + healthy per-country `srv.us` links and their IP variants |
| `ENHANCED-LINKS.txt` | Pure `vless://` local enhanced links |
| `ENHANCED-LINKS.json` | Manifest: nodes, public rows, omissions, health, IP info |
| `ENHANCED-PUBLIC-LINKS.txt` | All active public provider links (domain + IP) |
| `srvus-links.txt`, `cloudflared-links.txt`, `tunnlgg-links.txt` | Per-tunnel link lists (domain variants followed by IP variants) |
| `ALL-PUBLIC-LINKS.txt` | Aggregate public link list |
| `metadata.json` | Secret-free counts, hosts, health and omission reasons |
| `SUBSCRIPTION-URL.txt` | Operator-only private Base64 subscription URLs |

The existing srv.us HTTP ingress serves private Base64 subscription views at
`/sub/<token>` for `all`, `srvus`, `cloudflared`, and `tunnlgg`. Domain links
and their IP variants are published together in the same views; existing
domain subscription URLs and tokens remain stable. Each view is refreshed
atomically; removed countries and dead IPs disappear immediately.

## Clean-IP scanning

`vpnslots/ipscan.py` collects every hostname used by the Codespace's links
(direct, per-country legacy, and shared public provider hosts), resolves DNS
A records plus cached/configured candidates, probes each candidate with TCP 443
+ TLS certificate/SNI validation + HTTP check (with HTTP/2 fallback for gRPC
hosts), and ranks the working IPs by latency. The best IP is active and backups
are retained. The background IP health loop repeats the scan every 30 seconds,
promotes backups, rescans DNS, and atomically rewrites links/subscriptions when
anything changes. Domain links remain usable even if scanning fails.

## Quick start

1. Create a GitHub Codespace from this repository.
2. Wait for the devcontainer build and automatic bootstrap. No manual commands
   are required: `postStartCommand`/`postAttachCommand` run
   `.devcontainer/bootstrap.sh`, which installs the cron guard, ensures the
   stack, and launches the guardian/supervisor/daemon.
3. Inspect status and links:

   ```bash
   make status
   make links
   make enhanced-subscription-url
   ```

4. Verify public connectivity:

   ```bash
   make verify
   make enhanced-verify
   ```

## Configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `VPN_SLOT_COUNTRIES` | `auto` | `auto` discovers every available VPN Gate country; explicit comma-separated ISO codes are also supported for testing |
| `VPN_SLOT_STATE_ROOT` | `/var/lib/vpn-slots` | Persistent slots, catalog cache, IP mappings, enhanced/public state |
| `VPN_SLOT_LOCK` | `/run/srvus-vless-node.lock` | Supervisor lock file |
| `VPN_SLOT_GUARDIAN_LOCK` | `/run/srvus-vless-node.guardian.lock` | Guardian lock file |
| `VPN_SLOT_TCP443_POLICY` | `prefer` | Relay TCP/443 policy: `off`, `prefer`, or `require` |
| `VPN_IPSCAN_EXTRA_IPS` | unset | Optional comma-separated extra candidate IPs to test with the correct SNI/Host |
| `PSIPHON_ENABLED` | `1` | Enable Psiphon egress provider |
| `PSIPHON_REGIONS` | `US,DE,NL,CA,GB,FR,JP,SG,CH,AT,SE` | Psiphon egress regions to start and verify |
| `PSIPHON_BIN` | auto | Override `psiphon-tunnel-core` binary path |
| `RISEUP_ENABLED` | `1` | Enable Riseup egress provider |
| `ENHANCED_REALITY_SNI` | `www.microsoft.com` | REALITY spoofed SNI |
| `ENHANCED_REALITY_DEST` | `<SNI>:443` | REALITY destination |
| `ENHANCED_CLOUDFLARED_MODE` | `auto` | `off`, `auto`, `quick`, or `named` |
| `ENHANCED_CLOUDFLARED_TOKEN` | unset | Named tunnel token (env/secret only) |
| `ENHANCED_CLOUDFLARED_DOMAIN` | unset | Named tunnel hostname |
| `ENHANCED_CLOUDFLARED_GRPC_DOMAIN` | unset | Optional named gRPC hostname |
| `ENHANCED_CLOUDFLARED_HTTPUPGRADE_DOMAIN` | unset | Optional named HTTPUpgrade hostname |
| `ENHANCED_CLOUDFLARED_TARGET` | `direct` | Node exposed by cloudflared |
| `ENHANCED_PUBLIC_PROVIDERS` | `srvus,cloudflared,tunnlgg` | Public tunnel providers, or `off` |

Slot allocations are stored in `<state_root>/slots.json`. Existing JP/AU/KR
identities are reserved and preserved; new countries receive the lowest free
index (ports, subnets, state directories and credentials stay stable).

## Operations

| Command | Purpose |
| --- | --- |
| `make start` / `make run` | Run idempotent bootstrap and ensure supervision |
| `make stop` | Stop supervision and all node processes |
| `make status` | Show direct, dynamic slot and enhanced status |
| `make links` | Print `ALL-LINKS.txt` |
| `make logs` | Show recent supervisor/ingress/direct logs |
| `make verify` | Public end-to-end direct + every active slot checks |
| `make slots-verify` | Slot isolation and state-machine checks |
| `make slots-livecheck` | Live public VLESS/DNS checks per slot |
| `make enhanced-render` | Render/validate enhanced Xray config and links |
| `make enhanced-apply` | Start enhanced Xray stack and public tunnels |
| `make enhanced-links` | Refresh enhanced/public/subscription artifacts |
| `make enhanced-status` | Show enhanced/public tunnel status |
| `make enhanced-verify` | Verify enhanced isolation/public links/subscriptions |
| `make enhanced-subscription-url` | Print operator subscription URLs (`SUB_ROTATE=<view>` rotates) |
| `make ip-scan` | Rescan current domains for clean IPs and refresh IP links |
| `make test` | Run unit and isolated integration tests |
| `make lint` | Syntax, ShellCheck, Python compilation and JSON checks |

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and
[docs/OPERATIONS.md](docs/OPERATIONS.md) for details.

## Security and acceptable use

- **Trust model.** `srv.us` terminates TLS and can observe connection metadata
  and plaintext VLESS payloads. VPN Gate volunteers terminate each slot's
  OpenVPN tunnel and can observe traffic not otherwise encrypted. VLESS adds no
  inner encryption.
- **Service terms.** Running a VPN exit on Codespaces is outside GitHub's
  intended development use, and VPN Gate prohibits abusive traffic. The
  operator is responsible for complying with both.
- **Secrets.** Never commit `.node-state/`, `/var/lib/vpn-slots/`, generated
  Link files, `metadata.json`, `SUBSCRIPTION-URL.txt`, subscription tokens/URLs,
  private keys, UUIDs, Cloudflare tokens, or live links. State directories use
  mode `700` and secret/link files mode `600`. Metadata/manifests omit private
  keys, UUIDs, full URIs, tokens, and full subscription URLs by construction.

## Repository layout

```text
.devcontainer/
  Dockerfile             Image with Xray, OpenVPN, OpenSSH, networking, Python, cron
  devcontainer.json      Privileged container; auto-starts bootstrap on start/attach
  bootstrap.sh           Idempotent ensure, cron guard, guardian launch
  guardian.sh            Locked guardian keeping one supervisor available
  supervisor.sh          Locked supervisor keeping one daemon available
  verify.sh              Public end-to-end verification wrapper
  lib.sh                 Shared script validation helpers
  vpnslots/
    catalog.py           Dynamic VPN Gate country catalog + canonical country names
    slots.py             Persistent dynamic slot allocation + discovery
    psiphon.py           Psiphon binary/mirror/config/process engine per region
    riseup.py            Riseup public EIP/cert API, OpenVPN configs, exit checks
    providers.py         Shared provider egress-slot discovery
    geo.py               Multi-endpoint exit IP/country verification via SOCKS
    labels.py            Canonical tunnel/country/protocol labels
    ipscan.py            Clean-IP scanning, IP links and IP health loop
    config.py            Slot configuration and validation
    api.py               VPN Gate API parsing and candidate ranking
    engine.py            Per-country relay state machine
    prober.py            TCP/handshake/throughput probing ladder
    netns.py             Isolated namespace/veth/NAT lifecycle
    gateway.py           Per-country srv.us tunnels and Xray ingress
    links.py             ALL-LINKS.txt generation (domain + IP variants)
    direct.py            Direct node
    daemon.py            Unified supervisor + dynamic country reconciliation
    enhanced.py          Isolated multi-transport Xray stack
    public_exposure.py   srv.us/cloudflared/tunnl.gg public exposure + nginx
    public_artifacts.py  Provider files and metadata
    public_subscription.py Private Base64 subscription views
    public_health.py     Public provider health and self-healing
    verify.py, livecheck.py Verification harnesses
docs/
  ARCHITECTURE.md, OPERATIONS.md, PSIPHON.md, RISEUP.md
tests/                   Unit and isolated integration tests
.github/                 CI workflow, dependency updates, templates
Makefile                 Lint, test, operations and verification targets
```

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Run `make lint` and `make test` before
opening a pull request. Protocol/tunnel changes require live test evidence
before any pair is removed.

## License

[MIT](LICENSE)
