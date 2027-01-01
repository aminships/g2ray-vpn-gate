# Psiphon integration spike

## Question

Can Psiphon be added to the existing VPN Gate country-slot/subscription stack so
its egresses appear alongside VPN Gate countries with accurate labels?

## Investigation performed

- Inspected Psiphon's open-source tunnel core
  (`Psiphon-Labs/psiphon-tunnel-core`) and its Linux release-candidate binary
  (`psiphon-tunnel-core-binaries`, downloaded binary build
  `2026-12-04`, Go 1.26.11). The core is licensed **GPL-3.0**.
- The console client accepts a JSON configuration file and exposes local HTTP
  and SOCKS proxies (`LocalHttpProxyPort`, `LocalSocksProxyPort`) with an
  `EgressRegion` ISO-3166 alpha-2 field. Available regions are a
  Psiphon-specific subset (roughly 28 regions in current client
  implementations), not the VPN Gate country list.
- A minimal local config was tested with the Linux console binary:

  ```text
  propagation channel ID is missing from the configuration file
  ```

  Psiphon requires client configuration values issued by Psiphon Inc:
  `PropagationChannelId`, `SponsorId`, `RemoteServerListURLs`, and
  `RemoteServerListSignaturePublicKey` (plus optional server lists/provider
  payloads). These are not part of the open-source repository or VPN Gate API
  and cannot be derived automatically for a fresh Codespace.
- Psiphon is **not** a VPN Gate provider: it does not publish per-country
  OpenVPN configuration files, does not expose a selectable country server list
  comparable to the VPN Gate API, and its server/region availability can change
  independently. Treating Psiphon egresses as VPN Gate countries would make
  country labels and availability unreliable.

## Decision

Psiphon is **not enabled** in the automatic Codespace stack or merged into the
subscription at this time. The spike shows integration is not feasible as a
zero-configuration, automatically verified feature without:

1. Psiphon-issued client credentials/configuration supplied by the operator,
2. a way to enumerate and verify each egress region's actual exit country, and
3. acceptance of the GPL-3.0 binary/process and Psiphon service terms.

No Psiphon links are generated or advertised, so no link can carry an incorrect
country label.

## If future integration is desired

If an operator supplies approved Psiphon configuration in the future, the
integration should be a separate optional provider (disabled by default),
running one local SOCKS egress per verified region, placing it in the same
namespace/Xray routing model, verifying actual exit country before advertising,
and exposing it through the same tunnel/protocol matrix with explicit
`psiphon` labels. It must remain separate from the VPN Gate country catalog and
must remove links automatically when verification fails.
