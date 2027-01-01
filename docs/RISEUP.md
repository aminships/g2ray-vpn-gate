# Riseup integration

Riseup is supported as an additional egress provider alongside VPN Gate and
Psiphon.

## How it works

- `vpnslots/riseup.py` fetches Riseup's public anonymous VPN API:
  - gateway metadata: `https://api.black.riseup.net/3/config/eip-service.json`
  - anonymous combined client cert/key: `https://api.black.riseup.net/3/cert`
  - CA certificate: `https://black.riseup.net/ca.crt`
  No account or private credential is required. Files are cached privately
  (mode `600`) under `<state_root>/providers/riseup/` and refreshed with a TTL;
  a successful cached copy is kept if the API is temporarily unavailable.
- Gateways are grouped by the published location country code (for example
  Paris → France, Amsterdam → Netherlands, Montreal → Canada, Miami → United
  States) and become provider egress nodes (`riseup-fr`, `riseup-nl`,
  `riseup-ca`, `riseup-us`).
- Each egress is backed by the existing isolated netns + OpenVPN + namespace
  SOCKS engine. Candidates are scored with the existing TCP, OpenVPN handshake
  and 2 MB throughput probe ladder.
- After a gateway passes health checks, a real request through the namespace
  SOCKS proxy verifies the exit country (using public geo endpoints with
  fallback). Only matching exits are advertised; mismatches are banned and
  removed, while transient verifier failures fail closed without poisoning the
  relay ban list and are retried.

## Labels and links

Every healthy Riseup country egress gets all local protocols, all supported
public tunnels, domain + IP variants and a dedicated per-egress `srv.us`
hostname:

```text
srvus - France - Riseup - VLESS-WS-TLS
srvus - France - Riseup - VLESS-WS-TLS-IP
cloudflared - Canada - Riseup - VLESS-HTTPUpgrade-TLS
tunnlgg - Netherlands - Riseup - VLESS-XHTTP-TLS-IP
local - United States - Riseup - VLESS-REALITY
```

UDP DNS works normally through Riseup's OpenVPN namespace and is included in
live verification.

## Configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `RISEUP_ENABLED` | `1` | Set `0`/`false` to disable Riseup egress discovery |
