"""Riseup egress provider using its public anonymous VPN API.

Riseup publishes gateway metadata (``eip-service.json``) and an anonymous
combined client certificate/key plus CA certificate.  No account or private
credential is required.  Gateways are grouped by their published location
country and fed through the existing measured SlotEngine; every promoted
gateway is verified through its namespace SOCKS proxy to confirm the real exit
country matches the label.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import time
import urllib.request
from pathlib import Path

from . import geo
from .api import RelayCandidate
from .catalog import country_name, valid_country_code
from .config import DEFAULT_STATE_ROOT, make_slot
from .state import write_json, write_text

EIP_URL = "https://api.black.riseup.net/3/config/eip-service.json"
CERT_URL = "https://api.black.riseup.net/3/cert"
CA_URL = "https://black.riseup.net/ca.crt"
CATALOG_TTL = 3600.0
DEFAULT_FALLBACK_LOCATIONS = {
    "Amsterdam": "NL",
    "Miami": "US",
    "Montreal": "CA",
    "New York City": "US",
    "Paris": "FR",
    "Seattle": "US",
}


def enabled() -> bool:
    value = os.environ.get("RISEUP_ENABLED", "1").strip().lower()
    return value not in ("0", "false", "no", "off")


def _clean_env() -> dict:
    drop = {
        "http_proxy", "https_proxy", "all_proxy",
        "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
    }
    return {k: v for k, v in os.environ.items() if k not in drop}


def _fetch(url: str, timeout: int = 30) -> bytes:
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    req = urllib.request.Request(url, headers={"User-Agent": "g2ray-vpn-gate/1.0"})
    with opener.open(req, timeout=timeout) as resp:
        return resp.read()


class RiseupCatalog:
    """Fetch and cache the public Riseup gateway/certificate files."""

    def __init__(
        self,
        state_root: Path | str = DEFAULT_STATE_ROOT,
        *,
        ttl: float = CATALOG_TTL,
        fetcher=None,
        clock=None,
    ):
        self.state_root = Path(state_root)
        self.root = self.state_root / "providers" / "riseup"
        self.ttl = float(ttl)
        self.fetcher = fetcher or _fetch
        self.clock = clock or time.time
        self._loaded_at = 0.0
        self._data: dict | None = None
        self._last_error = ""
        self._load_cache()

    @property
    def eip_path(self) -> Path:
        return self.root / "eip-service.json"

    @property
    def cert_path(self) -> Path:
        return self.root / "cert.pem"

    @property
    def ca_path(self) -> Path:
        return self.root / "ca.crt"

    @property
    def meta_path(self) -> Path:
        return self.root / "meta.json"

    def _ensure_dir(self) -> None:
        self.root.mkdir(parents=True, exist_ok=True)
        os.chmod(self.root, 0o700)

    def _load_cache(self) -> None:
        try:
            raw = self.eip_path.read_text(encoding="utf-8")
            data = json.loads(raw)
        except (OSError, ValueError):
            return
        if not isinstance(data, dict):
            return
        cert_ok = self.cert_path.exists() and self.ca_path.exists()
        if cert_ok:
            self._data = data
        try:
            meta = json.loads(self.meta_path.read_text(encoding="utf-8"))
            self._loaded_at = float(meta.get("updated") or 0)
        except (OSError, ValueError, TypeError):
            self._loaded_at = 0.0

    def _write_private(self, path: Path, data: bytes) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(path.suffix + ".tmp")
        tmp.write_bytes(data)
        os.chmod(tmp, 0o600)
        os.replace(tmp, path)

    def refresh(self, *, force: bool = False) -> dict:
        now = self.clock()
        if (
            not force
            and self._data is not None
            and now - self._loaded_at < self.ttl
        ):
            return self._data
        try:
            eip = self.fetcher(EIP_URL)
            cert = self.fetcher(CERT_URL)
            ca = self.fetcher(CA_URL)
            data = json.loads(eip.decode("utf-8"))
            if not isinstance(data, dict) or not isinstance(data.get("gateways"), list):
                raise ValueError("invalid Riseup EIP payload")
            self._ensure_dir()
            self._write_private(self.eip_path, eip)
            self._write_private(self.cert_path, cert)
            self._write_private(self.ca_path, ca)
            write_json(self.meta_path, {
                "updated": int(now),
                "serial": data.get("serial"),
                "version": data.get("version"),
            }, mode=0o600)
            self._data = data
            self._loaded_at = now
            self._last_error = ""
        except Exception as exc:  # noqa: BLE001 - keep cached catalog on outage
            self._last_error = str(exc)[:200]
            if self._data is None:
                self._load_cache()
        return self._data or {}

    def last_error(self) -> str:
        return self._last_error

    def gateways_by_country(self, data: dict | None = None) -> dict[str, list[dict]]:
        data = data if data is not None else (self._data or {})
        locations = data.get("locations") if isinstance(data.get("locations"), dict) else {}
        result: dict[str, list[dict]] = {}
        for gw in data.get("gateways") or []:
            if not isinstance(gw, dict):
                continue
            location = str(gw.get("location") or "")
            loc = locations.get(location) if isinstance(locations.get(location), dict) else {}
            code = str(loc.get("country_code") or DEFAULT_FALLBACK_LOCATIONS.get(location, "")).upper()
            if not valid_country_code(code):
                continue
            ip = str(gw.get("ip_address") or "").strip()
            host = str(gw.get("host") or "").strip()
            if not ip and not host:
                continue
            transports = (
                ((gw.get("capabilities") or {}).get("transport")
                 if isinstance(gw.get("capabilities"), dict) else None)
                or []
            )
            port = 0
            proto = "tcp4"
            chosen_ports: list[int] = []
            for transport in transports:
                if not isinstance(transport, dict):
                    continue
                if str(transport.get("type") or "").lower() != "openvpn":
                    continue
                protocols = transport.get("protocols") or []
                ports = transport.get("ports") or []
                if "tcp" not in [str(p).lower() for p in protocols]:
                    continue
                for value in ports:
                    try:
                        chosen_ports.append(int(value))
                    except (TypeError, ValueError):
                        continue
            if not chosen_ports:
                continue
            # Prefer 443, then 1194, then 80/53, then any advertised TCP port.
            preference = [443, 1194, 80, 53]
            chosen = next((p for p in preference if p in chosen_ports), chosen_ports[0])
            entry = dict(gw)
            entry["_code"] = code
            entry["_country_name"] = country_name(code)
            entry["_ip"] = ip or host
            entry["_host"] = host or ip
            entry["_port"] = chosen
            entry["_proto"] = proto
            entry["_location"] = location
            result.setdefault(code, []).append(entry)
        for code in result:
            result[code].sort(key=lambda g: (str(g.get("_host") or ""), g.get("_ip") or ""))
        return result

    def countries(self) -> list[str]:
        return sorted(self.gateways_by_country())

    def config_text(self, gateway: dict) -> str:
        remote = gateway.get("_ip") or gateway.get("ip_address") or gateway.get("host")
        port = int(gateway.get("_port") or 1194)
        proto = str(gateway.get("_proto") or "tcp4")
        lines = [
            "client",
            "dev tun",
            "dev-type tun",
            f"proto {proto}",
            f"remote {remote} {port}",
            "nobind",
            "persist-key",
            "persist-tun",
            "remote-cert-tls server",
            "auth SHA512",
            "cipher AES-256-GCM",
            "data-ciphers AES-256-GCM",
            "tls-cipher TLS-ECDHE-ECDSA-WITH-AES-256-GCM-SHA384",
            "tls-version-min 1.2",
            "auth-nocache",
            "verb 3",
            f"ca {self.ca_path}",
            f"cert {self.cert_path}",
            f"key {self.cert_path}",
            "ping 10",
            "ping-restart 60",
        ]
        return "\n".join(lines) + "\n"

    def candidates_for(self, country: str) -> list[RelayCandidate]:
        code = str(country).strip().upper()
        gateways = self.gateways_by_country().get(code, [])
        candidates: list[RelayCandidate] = []
        for gw in gateways:
            ip = str(gw.get("_ip") or "")
            port = int(gw.get("_port") or 0)
            if not ip or not port:
                continue
            candidates.append(RelayCandidate(
                hostname=str(gw.get("_host") or ip),
                ip=ip,
                country=code,
                country_long=str(gw.get("_country_name") or country_name(code)),
                api_ping=100,
                api_speed=1000000,
                score=100,
                sessions=0,
                operator=f"Riseup {gw.get('_location') or ''}".strip(),
                config_b64="",
                config_text=self.config_text(gw),
                protocol="tcp",
                remote_port=port,
            ))
        return candidates


def verify_exit(slot, timeout: float = 10.0) -> tuple[bool, str, str]:
    """Verify the real exit country through the slot's namespace SOCKS proxy."""
    ok, country, ip, error = geo.probe_via_socks(
        f"{slot.ns_ip}:{slot.socks_port}", timeout=timeout,
    )
    if not ok:
        return False, "", error
    return True, country, ip


def discover_riseup_slots(
    state_root: Path | str = DEFAULT_STATE_ROOT,
    *,
    workspace: Path | str | None = None,
    netns_prefix: str = "netns",
    subnet_base: str = "10.210.0.0/16",
    probe_subnet_base: str = "10.250.0.0/16",
    test_mode: bool = False,
    base_ports: dict[str, int] | None = None,
    tcp443_policy: str | None = None,
    catalog: RiseupCatalog | None = None,
) -> list:
    if not enabled():
        return []
    root = Path(state_root)
    catalog = catalog or RiseupCatalog(root)
    data = catalog.refresh()
    countries = catalog.gateways_by_country(data)
    if not countries:
        return []
    from .slots import allocate_index

    result = []
    for code in sorted(countries):
        key = f"riseup-{code.lower()}"
        index = allocate_index(root, key, tcp443_policy)
        result.append(make_slot(
            code,
            index,
            state_root=root,
            netns_prefix=netns_prefix,
            subnet_base=subnet_base,
            probe_subnet_base=probe_subnet_base,
            test_mode=test_mode,
            base_ports=base_ports,
            workspace=workspace,
            tcp443_policy=tcp443_policy,
            country_name_value=country_name(code),
            provider="riseup",
            node_id=key,
            provider_label="Riseup",
        ))
    return result
