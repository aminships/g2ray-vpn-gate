# Operations

## Lifecycle

`bootstrap.sh` is the idempotent entry point invoked by devcontainer
`postStartCommand`, `postAttachCommand` and the every-minute cron guard.

```text
Codespace start/attach
  -> bootstrap.sh (bootstrap lock)
     -> validate config
     -> initial vpnslots ensure (dynamic countries, direct, tunnels, enhanced, IP scan)
     -> start locked guardian
        -> supervisor (daemon inherited lock)
           -> daemon
              -> discover all VPN Gate countries from catalog
              -> start/retire engines as catalog changes
              -> refresh ALL-LINKS.txt (domain + IP) and enhanced/public artifacts
              -> provider health thread (30s probes, selective restart/backoff)
              -> IP health thread (30s clean-IP probes/failover/rescan)
```

Useful commands:

```bash
make start            # idempotent bootstrap
make status           # JSON status for direct, active slots, links, enhanced
make links            # ALL-LINKS.txt (raw vless:// lines, domain then IP variants)
make enhanced-links   # refresh manifests/provider files/subscriptions
make enhanced-status  # provider/tunnel/subscription readiness
make stop             # intentional stop of supervision and processes
make logs             # recent logs
```

`VPN_SLOT_COUNTRIES=auto` is the default and discovers every available VPN
Gate country. For debugging, an explicit comma-separated ISO list (for example
`JP,KR`) can be passed to the CLI/Makefile. Invalid lists are rejected before
any state is created. There is no three-country cap; slot capacity is bounded
only by the persistent `/30`/port allocation range.

## Dynamic country behavior

- On startup and every catalog refresh (default 30s check, API snapshot TTL
  60s), the daemon compares available VPN Gate countries with active slots.
- New country → allocate lowest free index, start slot engine, per-country
  `srv.us` tunnel, Xray ingress and enhanced inbounds; link appears once the
  slot is `HEALTHY` and fresh.
- Missing country or zero valid VPN Gate candidates → stop that engine/tunnel/
  namespace and remove all of its links from `ALL-LINKS.txt`, enhanced manifests,
  provider files and subscription payloads immediately. Its private state and
  allocation identity remain so it can resume if it returns.
- API failures keep the last-known-good catalog/cache (no mass removal).
- Relay failure/disconnect uses the existing engine flow: health detection →
  cached failover → fresh probe/ban/rotate → fail closed if nothing passes.
- `metadata.json` and manifests never retain removed country rows. The catalog
  cache is private `<state_root>/catalog.json` (mode 600).

### Inspecting dynamic state

```bash
cat /var/lib/vpn-slots/slots.json       # country -> index allocation
cat /var/lib/vpn-slots/catalog.json     # last API snapshot metadata/raw (private)
for d in /var/lib/vpn-slots/*/status.json; do ...; done
```

## Accurate labels

Labels always contain the tunnel/provider, full country name and protocol:

```text
srvus - United States - VLESS-WS-TLS
cloudflared - Japan - VLESS-HTTPUpgrade-TLS
tunnlgg - South Korea - VLESS-XHTTP-TLS-IP
local - Direct - VLESS-REALITY
```

- Country names come from the catalog's canonical ISO map (falling back to the
  API country name for non-standard codes), never from slot indices.
- Labels are verified by tests against the node's country and transport.
- Removed/inactive countries cannot appear in payloads because generation is
  driven from the active healthy slot list.

## Protocol and tunnel matrix

Every healthy node gets all supported protocols across all active tunnels:

| Tunnel | Protocols |
| --- | --- |
| Local enhanced | `ws-tls`, `grpc-tls`, `httpupgrade-tls`, `reality`/`vision-tls`, `xhttp-tls`, `quic` when accepted by `xray run -test` |
| `srv.us` | `ws-tls`, `grpc-tls`, `httpupgrade-tls`, `xhttp-tls` |
| `cloudflared` | `ws-tls`, `httpupgrade-tls` |
| `tunnl.gg` | `xhttp-tls` |
| Legacy per-country `srv.us` | VLESS WS TLS |

Unsupported pairs are recorded as omitted with reasons. Do not delete a
protocol/tunnel pair without first running live end-to-end tests proving it
cannot work; conversely, add a pair back if live tests show it works.

## Clean-IP links

- Startup ensure runs an IP scan after public hostnames are available. The
  background loop repeats every 30s.
- Mappings live in `/var/lib/vpn-slots/ipscan.json` (mode 600) keyed by domain
  with active IP, backups, latency and timestamp.
- Candidates are DNS A records, previous active/backups, Cloudflare edge
  defaults for `trycloudflare.com`, and `VPN_IPSCAN_EXTRA_IPS`.
- Each IP is verified by TCP 443 + TLS certificate check with the domain SNI +
  HTTP `/healthz` (HTTP/2 fallback for gRPC edge hosts).
- Dead active IP → promote best verified backup; DNS change → rescan; no
  working IP → mapping removed and IP links disappear from the next atomic
  refresh. Domain links keep working.
- To inspect: `jq . /var/lib/vpn-slots/ipscan.json`.
- To add extra candidate IPs for testing (still validated with correct SNI):
  `VPN_IPSCAN_EXTRA_IPS=203.0.113.10,203.0.113.11`.

## Subscriptions

`SUBSCRIPTION-URL.txt` (mode 600) has four operator URLs served through the
existing `srv.us` HTTP ingress: `all`, `srvus`, `cloudflared`, `tunnlgg`.
Payloads are standard padded Base64 of LF-separated `vless://` lines and now
contain both domain links and their IP variants in the same views. Existing
tokens and URLs are persisted/unchanged unless explicitly rotated:

```bash
make enhanced-subscription-url
SUB_ROTATE=all make enhanced-subscription-url
```

- Nginx serves only `GET`/`HEAD` on `/sub/<token>`, returns `404` for empty
  views, rate limits, disables `/sub/` logging and sets `Cache-Control:
  no-store`.
- `SUBSCRIPTION-URL.txt` is removed when srv.us ingress is unavailable and
  restored with the same tokens when it returns.

## Provider backoff and recovery

- Provider processes are rechecked every 5s ensure tick; health probes run every
  30s.
- Three consecutive health failures restart only the affected provider and
  rotate its ephemeral hostname.
- Provisioning failures (for example cloudflared quick tunnel HTTP 429) enter
  exponential backoff (60s, 120s, ... capped at 600s) instead of respawning
  every 5s; a successful start clears the backoff.
- When a provider host rotates, the old hostname disappears from artifacts and
  the IP scanner prunes its mapping on the next cycle.

## Psiphon and Riseup providers

- **Psiphon** (`PSIPHON_ENABLED=1`, default): starts one tunnel-core process
  per `PSIPHON_REGIONS` entry, uses a local loopback mirror of the signed
  public server list, verifies each region's real exit country, and removes
  links/restarts failed regions with exponential backoff. Binary is installed
  in the image (checksum-pinned) and also auto-downloaded/verified if missing.
  See [PSIPHON.md](PSIPHON.md).
- **Riseup** (`RISEUP_ENABLED=1`, default): fetches public anonymous
  `eip-service.json`, client cert/key and CA into
  `<state_root>/providers/riseup/`, groups gateways by location country, and
  probes/promotes them with the isolated SlotEngine plus real exit-country
  verification. See [RISEUP.md](RISEUP.md).
- Both providers expose healthy egresses as provider nodes through the same
  protocols, tunnels, domain/IP links, per-egress `srv.us` hostnames and
  subscription views, with labels containing tunnel + full country + provider
  + protocol.
- Provider node keys are separate from country codes (`psiphon-us`,
  `riseup-fr`), so VPN Gate, Psiphon and Riseup can coexist for the same
  country without port/credential/label collisions.
- Check provider state with:

  ```bash
  for f in /var/lib/vpn-slots/psiphon-*/status.json /var/lib/vpn-slots/riseup-*/status.json; do
    jq -c '{node,state,reason}' "$f"
  done
  ```

## Verification and testing

Run before and after any change:

```bash
make lint
make test
make slots-verify
make verify                 # live public direct + every active slot
make slots-livecheck        # public VLESS/UDP DNS/exit-country checks
make enhanced-verify        # enhanced isolation/public links/subscriptions
```

Acceptance criteria:

- Fresh Codespace starts automatically via devcontainer without manual setup.
- All currently available VPN Gate countries are discovered; unavailable ones
  (for example AU when VPN Gate has no AU relays) are absent from links.
- Every healthy node has all supported protocol/tunnel links with accurate
  labels, plus IP variants when a clean IP is verified.
- Subscription views decode to domain + IP links; removed countries/dead IPs
  disappear atomically.
- Killing processes/providers/relays leads to automatic recovery/removal.

## Limits and policy

- `srv.us` has no documented hard per-user tunnel maximum, but each country
  creates a persistent reverse SSH tunnel + hostname; keep the number of
  active countries reasonable and monitor provider logs/limits. Public tunnel
  providers have their own rate limits and policies (for example cloudflared
  quick tunnel provisioning can return 429 and is backed off).
- VPN Gate volunteer servers have variable availability and capacity; relays
  are probed before promotion and banned temporarily on failure.
- Running VPN exits on GitHub Codespaces is outside GitHub's intended
  development use. VPN Gate prohibits abusive traffic. Operators are
  responsible for complying with all applicable provider policies/terms.
- Never commit state, generated link files, subscription tokens/URLs, private
  keys or UUIDs.

## Troubleshooting

- **A country is missing from links:** check `catalog.json` candidate count and
  `<country>/status.json`. A country with candidates but no healthy relay stays
  `FAIL_CLOSED` until a relay passes probing; a country absent from catalog is
  retired immediately.
- **Slots not probing:** check `supervisor.log` and `slots.json`; restart with
  `make stop && make start`.
- **Provider link missing:** check `metadata.json` provider reason/health and
  provider log under `/var/lib/vpn-slots/enhanced/public/`. Backoff reason is
  shown in status.
- **IP variants missing for one host:** check `ipscan.json` and run the health
  cycle; ensure DNS/TLS/health checks pass from the Codespace.
- **Subscription URL file missing:** srv.us HTTP ingress is not ready; check
  `make enhanced-status` / `metadata.json`.
