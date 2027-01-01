# Psiphon integration

Psiphon is supported as an additional egress provider alongside VPN Gate
countries.

## How it works

- The devcontainer installs a checksum-pinned `psiphon-tunnel-core` Linux
  binary (GPL-3.0) from
  `Psiphon-Labs/psiphon-tunnel-core-binaries`. If the binary is missing in an
  existing Codespace, `vpnslots/psiphon.py` downloads the same pinned build,
  verifies its SHA-256 and stores it under the private state directory.
- Each configured region runs its own `psiphon-tunnel-core` process with a
  local SOCKS proxy (`LocalSocksProxyPort`) and a persistent datastore.
- The config uses the public bootstrap values shipped inside public Psiphon
  clients: `PropagationChannelId`, `SponsorId`, `RemoteServerListURLs`,
  `RemoteServerListSignaturePublicKey`, plus the companion server-entry keys.
  These are public client identifiers, not private user credentials.
- To avoid unreliable tunnel-core downloads inside Codespaces, the provider
  fetches the signed public server-list package over HTTPS itself and serves it
  to the tunnel core over a loopback-only HTTP mirror. The tunnel core still
  verifies the package signature with the public key before using it.
- DNS resolution in Codespaces is configured to prefer public alternate
  resolvers with QName case matching disabled, avoiding failures caused by the
  systemd-resolved stub rewriting DNS question casing.
- Every region is verified with a real request through its SOCKS proxy using
  public geo endpoints (ipinfo.io, ipwho.is, ipapi.co). A region is advertised
  only when the observed exit country matches the requested region.
- If the process dies, probe requests fail, or the exit country is wrong, the
  region fails closed, its links are removed, and the process is restarted with
  exponential backoff.

## Default regions

`US,DE,NL,CA,GB,FR,JP,SG,CH,AT,SE` (override with `PSIPHON_REGIONS` or disable
with `PSIPHON_ENABLED=0`). Regions are allocated persistent slot indices and go
through the same enhanced stack, public tunnels, IP scanner and subscription
pipeline as VPN Gate countries.

## Labels and links

Every healthy Psiphon region gets all local protocols, all supported public
tunnels, domain + IP variants, and a dedicated per-egress `srv.us` hostname:

```text
srvus - United States - Psiphon - VLESS-WS-TLS
srvus - United States - Psiphon - VLESS-WS-TLS-IP
cloudflared - Germany - Psiphon - VLESS-HTTPUpgrade-TLS
tunnlgg - Japan - Psiphon - VLESS-XHTTP-TLS-IP
local - Canada - Psiphon - VLESS-REALITY
```

## Notes and limits

- Psiphon local SOCKS does not forward UDP, so UDP DNS checks are relaxed for
  Psiphon egresses; TCP-based links and protocols work normally.
- Psiphon is a separate provider from VPN Gate and keeps its own title in
  labels (`Psiphon`) so country/egress attribution is never ambiguous.
- `psiphon-tunnel-core` is GPL-3.0 software; see its upstream repository and
  license for source/attribution.
