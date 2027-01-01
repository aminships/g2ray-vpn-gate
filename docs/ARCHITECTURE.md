# Architecture

This document describes the direct VLESS node, dynamic VPN Gate country slots,
the isolated enhanced transport stack, public exposure, IP scanning and
private subscriptions that share one Codespace and one supervision plane.

## Goals

- Keep one stable direct VLESS node and one isolated slot for **every country
  currently available on VPN Gate**, without hardcoding countries.
- Give every active country a persistent identity, its own per-country
  `srv.us` hostname, and entries in the shared public subscription.
- Keep each slot's VPN traffic isolated in its own namespace and fail closed
  when unhealthy.
- Keep the stack running automatically for as long as the Codespace runs.
- Advertise only healthy, fresh, verified links with accurate labels.
- Provide domain links plus verified clean-IP variants in the same subscription.

## Components

| Component | Runs in | Responsibility |
| --- | --- | --- |
| `bootstrap.sh` | Host | Idempotent entry from Codespace start/attach; initial ensure, cron guard, guardian launch |
| `guardian.sh` | Host | Keeps one supervisor available |
| `supervisor.sh` | Host | Keeps one daemon available |
| `daemon.py` | Host | Dynamic catalog reconciliation, engines, ingress/tunnels, links, enhanced refresh, health threads |
| `catalog.py` | Host | Shared cached VPN Gate country catalog and canonical country names |
| `slots.py` | Host | Persistent slot allocation (indices/ports/subnets/credentials) |
| `SlotEngine` | Host | Relay probing, promotion, health, failover, bans, rotation, fail-closed |
| Xray direct | Host | Loopback VLESS WS inbound (`10000`) routed to `freedom` |
| Direct srv.us tunnel | Host | Persistent reverse SSH tunnel to the direct node |
| Xray slot ingress | Host | One VLESS inbound per active country routed to that namespace SOCKS |
| Per-country srv.us tunnels | Host | One reverse SSH tunnel/hostname per active country |
| Slot namespaces | Isolated netns | `/30` veth, NAT, Xray SOCKS (TCP/UDP), OpenVPN client, default route |
| Enhanced Xray | Host | Isolated multi-transport inbounds for direct + every active country |
| Public nginx proxy | Host | Loopback-only multiplexer for public tunnels + private subscription views |
| Public providers | Host | `srv.us`, `cloudflared` quick/named, `tunnl.gg` |
| `ipscan.py` | Host | Clean-IP scan, IP URI variants, background IP health/failover |
| `public_exposure.py` | Host | Provider lifecycle, hostname discovery, nginx config, backoff |
| `public_health.py` | Host | Provider health probes and selective provider restart |
| `public_artifacts.py` | Host | Per-provider files and secret-free metadata |
| `public_subscription.py` | Host | Private persisted-token Base64 subscription views |
| cron guard | Host | Runs `bootstrap.sh` every minute to restart a missing guardian |

## Dynamic country lifecycle

```text
VPN Gate API snapshot (shared, cached, TTL)
  -> catalog.py: codes + canonical full names + candidates
  -> daemon reconciliation (periodic):
       new country      -> allocate stable index -> SlotConfig -> start engine/tunnel/ingress
       existing country -> leave stable identity and processes untouched
       missing country  -> stop engine/tunnel/namespaces, remove from all links/subscriptions
  -> SlotEngine selects best healthy relay as before
  -> only HEALTHY/fresh slots enter link files, enhanced manifest, artifacts, subscriptions
```

- `jp=1`, `au=2`, `kr=3` remain reserved for existing live identities. New
  countries get the lowest free index in `<state_root>/slots.json` and keep it
  if they leave and return later.
- A successful catalog snapshot that no longer contains a country (or contains
  zero valid candidates) retires it immediately. Transient API failures retain
  the last-known-good catalog/cache instead of removing everyone.
- If a country has candidates but none pass probing, its engine fails closed and
  its links are omitted until a relay becomes healthy.

## Request flow

```text
client --VLESS/WS/TLS--> srv.us --> direct Xray 127.0.0.1:10000 --> freedom
client --VLESS/WS/TLS--> srv.us --> slot Xray 127.0.0.1:101xx
  --> namespace SOCKS 10.210.<index>.2:1080x
  --> OpenVPN tun0 --> VPN Gate relay --> destination

client --VLESS/WS/gRPC/HTTPUpgrade/XHTTP/TLS--> public tunnel
  --> loopback nginx (11500/11501/11502)
  --> enhanced Xray 127.0.0.1:114xx
  --> direct freedom OR slot namespace SOCKS --> OpenVPN --> VPN Gate relay
```

## Public endpoints and credentials

- Direct node state lives in `.node-state/` (mode `700`): ed25519 key, UUID,
  WebSocket path, hostname and logs.
- Each country slot uses `/var/lib/vpn-slots/<country>/` (mode `700`) with its
  own key, hostname, UUID, WebSocket path, OpenVPN/SOCKS state, logs and bans.
- The enhanced stack owns `/var/lib/vpn-slots/enhanced/` (mode `700`) with
  credentials, REALITY/TLS material, Xray config, public state, subscription
  tokens/payloads and logs. Private files are mode `600`.
- `ALL-LINKS.txt` and public artifacts are mode `600`, gitignored, and contain
  only raw `vless://` lines, one per line, no headers/comments/blank lines.
- Canonical labels contain tunnel, full country name, and protocol/transport:
  `srvus - United States - VLESS-WS-TLS`, with `-IP` suffix for IP variants and
  `local` for loopback-only enhanced links.

## Enhanced stack and tunnels

- **Ports.** `11400 + slot_index*10 + variant_index` on `127.0.0.1`.
  Variants: `ws-tls` (0), `grpc-tls` (1), `httpupgrade-tls` (2), `reality` (3)
  or `vision-tls` fallback, `quic` (4/5 positions per VARIANTS ordering), and
  `xhttp-tls`. Ports derive from the persistent slot index, so existing slots
  keep stable ports and new countries allocate non-colliding ports.
- **Local links.** `ENHANCED-LINKS.txt` contains pure local/enhanced URIs for
  the direct node and healthy slots; `ENHANCED-LINKS.json` carries metadata,
  omissions, public rows and labels.
- **Public exposure.** A private nginx process multiplexes paths behind
  loopback-only ports `11500` (HTTP/1.1), `11501` (h2c) and `11502` (TLS h2/cloudflared).
  Provider capability matrix (tested):
  - `srv.us`: `ws-tls`, `grpc-tls`, `httpupgrade-tls`, `xhttp-tls`
  - `cloudflared` quick: `ws-tls`, `httpupgrade-tls`
  - `tunnl.gg`: `xhttp-tls`
  - `reality`/`vision-tls`/`quic` cannot traverse TLS-terminating HTTP tunnels
    and are recorded as omitted with reasons.
- Every active node gets all supported variants for every active public tunnel.
  Each provider's file/meta contains domain links followed by their IP variants.
- Provider lifecycle keeps tunnels alive, discovers/rotates ephemeral hostnames,
  and backs off exponentially on provisioning failures (e.g. rate limits)
  instead of hammering the provider.
- **Public health.** A background thread probes each complete provider at most
  once every 30s (HTTP `/healthz` 200; gRPC HTTP/2 valid response). Three
  consecutive failures restart only that provider, rotate its hostname, reset
  backoff on success and atomically refresh artifacts/subscriptions.

## Clean-IP links and monitoring

- `ipscan.py` collects unique domains from direct, per-country legacy and
  shared public provider hostnames.
- Candidate IPs come from DNS A records, previous active/backup IPs, optional
  extra candidates (Cloudflare edge defaults for `trycloudflare.com` and
  `VPN_IPSCAN_EXTRA_IPS`). Each candidate is verified with TCP 443, TLS
  certificate validation using the original hostname as SNI, and an HTTP
  `/healthz` request (HTTP/2 prior-knowledge fallback for gRPC hosts).
- The best measured IP is active; up to three backups are stored in private
  `<state_root>/ipscan.json` (mode `600`).
- IP variants replace only the URI address with the verified IP while keeping
  `sni`, `host`, `alpn`, `path`, and all other parameters equal to the domain
  link, so TLS validation remains tied to the domain. Labels gain `-IP`.
- At startup `ensure_enhanced` runs a scan after provider hostnames are known.
  The background IP health loop repeats every 30s, promotes backups when the
  active IP fails, rescans DNS/pools, removes mappings with no working IP and
  atomically refreshes `ALL-LINKS.txt`, enhanced manifests, provider files and
  subscriptions. Domain links are unaffected by IP failures.
- Domain and IP links are published together in the same private subscription
  views (`all`, `srvus`, `cloudflared`, `tunnlgg`); tokens and URLs stay stable.

## Isolation and fail-closed behavior

| Resource | Rule |
| --- | --- |
| Namespace | One netns + `/30` veth pair + NAT rules per country index |
| Default route | Absent until OpenVPN installs it; fail closed on any local fault |
| State | Independent directory/ports/keys/locks per slot |
| Routing | Enhanced unknown traffic goes to first `blackhole` outbound |
| Supervision | Crash of one slot/tunnel/provider never stops the direct node or other slots |

- On any health failure, the engine stops OpenVPN/SOCKS and flushes routes for
  that slot only; its links are omitted immediately.
- Host namespace continues routing normally; the direct node lives in host
  namespace and is independent of all country namespaces.
- `/etc/netns/<namespace>/resolv.conf` pins each slot resolver inside the slot.

## Slot engine states

```text
STOPPED -> PROBING -> STARTING -> HEALTHY
                       \-> BANNED -> FAIL_CLOSED
HEALTHY -> DEGRADED -> (cached failover | PROBING)
```

- `PROBING` runs TCP, real OpenVPN handshake, timed transfer and scoring.
- `STARTING` launches OpenVPN and verifies namespace route, SOCKS, TCP health
  and UDP DNS.
- `HEALTHY` keeps the champion; a challenger must beat it by 20% for five
  minutes before promotion.
- `BANNED` expires after TTL; local faults are never banned.
- `FAIL_CLOSED` is explicit when no relay passes.

## Psiphon and Riseup egress providers

- **Psiphon** (`psiphon.py`): one `psiphon-tunnel-core` process per configured
  region, unique local SOCKS ports, public client bootstrap constants,
  loopback mirror for the signed server list, DNS resolver workaround, and
  real exit-country verification (with backup geo endpoints) before publishing.
  Regions are provider nodes (`psiphon-us`, etc.) with their own slot indices,
  credentials, tunnels, enhanced inbounds and subscription entries. Failed
  regions fail closed/remove links and restart with backoff.
- **Riseup** (`riseup.py`): fetches the public anonymous EIP/cert/CA API,
  groups gateways by published country location, builds OpenVPN profiles and
  runs them through the existing isolated SlotEngine with real exit-country
  verification after health/throughput probing. Mismatched exits are banned;
  transient verifier failures fail closed without banning.
- **Provider nodes** use unique node keys (`PSIPHON-US`, `RISEUP-FR`) in
  enhanced credentials, ports, tags, nginx paths, metadata and labels, so a
  provider egress in the same country as a VPN Gate slot never collides.
- **Labels** include tunnel + full country + provider + protocol (+ `-IP`):
  `srvus - United States - Psiphon - VLESS-WS-TLS`,
  `srvus - France - Riseup - VLESS-WS-TLS-IP`.
- **High-index ports:** enhanced loopback ports use the legacy range for
  indices 0–9 and a higher non-colliding range (16000+) for provider/large
  indices, with a startup collision check against the public nginx ports.
- Psiphon local SOCKS is TCP-only; UDP DNS checks are relaxed for Psiphon
  links while TCP protocols, tunnels and IP variants are verified end-to-end.

## Trust model

```text
client --TLS--> srv.us/public tunnel (sees metadata and plaintext VLESS)
       --VLESS--> Codespace (sees traffic in the clear after VLESS)
       --OpenVPN--> VPN Gate volunteer (terminates the slot tunnel)
       --> destination
```

There is no inner VLESS encryption. Use the stack only for traffic you are
comfortable exposing under this trust model and in accordance with GitHub
Codespaces and VPN Gate terms.
