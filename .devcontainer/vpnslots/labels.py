"""Canonical human-readable link labels.

Every generated link label names the public tunnel/provider, the full country
name (or Direct for the Codespace egress), the egress provider when it is not
VPN Gate, and the protocol/transport.  Labels are deterministic and are kept
free of internal slot indices.
"""

from __future__ import annotations

from .catalog import country_name

PROTOCOL_LABELS = {
    "ws-tls": "VLESS-WS-TLS",
    "grpc-tls": "VLESS-gRPC-TLS",
    "httpupgrade-tls": "VLESS-HTTPUpgrade-TLS",
    "xhttp-tls": "VLESS-XHTTP-TLS",
    "reality": "VLESS-REALITY",
    "vision-tls": "VLESS-Vision-TLS",
    "quic": "VLESS-QUIC",
    "legacy-ws": "VLESS-WS-TLS",
    "psiphon-socks": "VLESS-WS-TLS",
}

TUNNEL_LABELS = {
    "srvus": "srvus",
    "cloudflared": "cloudflared",
    "cloudflare": "cloudflared",
    "tunnlgg": "tunnlgg",
    "tunnl": "tunnlgg",
    "local": "local",
    "direct": "srvus",
}


def protocol_label(protocol: str) -> str:
    return PROTOCOL_LABELS.get(protocol, protocol)


def tunnel_label(tunnel: str) -> str:
    return TUNNEL_LABELS.get(tunnel, tunnel)


def node_label(node: str, country_name_value: str | None = None) -> str:
    if str(node).lower() == "direct":
        return country_name_value or "Direct"
    if country_name_value:
        return country_name_value
    return country_name(str(node))


def make_label(
    tunnel: str,
    node: str,
    protocol: str,
    *,
    ip: bool = False,
    egress: str = "",
    country: str | None = None,
) -> str:
    """Build a canonical label fragment (unquoted).

    Example: ``srvus - United States - VLESS-WS-TLS`` or
    ``srvus - United States - VLESS-WS-TLS-IP``.  Psiphon egresses include the
    egress provider: ``srvus - United States - Psiphon - VLESS-WS-TLS``.
    """
    tunnel_part = tunnel_label(tunnel)
    place = node_label(node, country)
    proto = protocol_label(protocol)
    if ip:
        proto = f"{proto}-IP"
    parts = [tunnel_part, place]
    if egress:
        parts.append(egress)
    parts.append(proto)
    return " - ".join(parts)
