"""Clean-IP discovery and IP-variant link generation.

Every public hostname used by a link is resolved/scanned and verified with a
real TCP + TLS (SNI/Host) + HTTP health request.  The best verified IP is
stored in a private state file; link generators use it to emit IP variants
alongside the unchanged domain links.
"""

from __future__ import annotations

import concurrent.futures
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import time
from pathlib import Path
from urllib.parse import parse_qs, quote, unquote, urlsplit

from .state import file_lock, read_json, write_json

SCHEMA = "clean-ip-map-v1"
DEFAULT_TIMEOUT = 4.0
DEFAULT_MAX_BACKUPS = 3
DEFAULT_EXTRA_IPS = {
    "trycloudflare.com": ("104.16.0.1", "104.17.0.1", "172.64.0.1"),
}
_IPV4_RE = re.compile(r"^(?:\d{1,3}\.){3}\d{1,3}$")


def mapping_path(state_root: Path | str = "/var/lib/vpn-slots") -> Path:
    return Path(state_root) / "ipscan.json"


def _write_mapping(state_root: Path | str, data: dict) -> None:
    path = mapping_path(state_root)
    path.parent.mkdir(parents=True, exist_ok=True)
    write_json(path, data)


def load_mappings(state_root: Path | str = "/var/lib/vpn-slots") -> dict:
    raw = read_json(mapping_path(state_root), {})
    if not isinstance(raw, dict):
        return {"schema": SCHEMA, "updated": 0, "hosts": {}}
    hosts = raw.get("hosts")
    clean: dict[str, dict] = {}
    if isinstance(hosts, dict):
        for host, value in hosts.items():
            if not isinstance(host, str) or not isinstance(value, dict):
                continue
            ip = value.get("ip")
            if not isinstance(ip, str) or not valid_ipv4(ip):
                continue
            backups = [
                item for item in (value.get("backups") or [])
                if isinstance(item, str) and valid_ipv4(item) and item != ip
            ]
            clean[host.lower()] = {
                "ip": ip,
                "backups": backups[:DEFAULT_MAX_BACKUPS],
                "latency_ms": float(value.get("latency_ms") or 0),
                "updated": int(value.get("updated") or 0),
            }
    return {
        "schema": SCHEMA,
        "updated": int(raw.get("updated") or 0),
        "hosts": clean,
    }


def save_mappings(state_root: Path | str, mappings: dict) -> None:
    hosts = mappings.get("hosts") if isinstance(mappings, dict) else {}
    if not isinstance(hosts, dict):
        hosts = {}
    normalized = {}
    for host, value in hosts.items():
        if not isinstance(host, str) or not isinstance(value, dict):
            continue
        ip = value.get("ip")
        if not isinstance(ip, str) or not valid_ipv4(ip):
            continue
        normalized[host.lower()] = {
            "ip": ip,
            "backups": [
                item for item in (value.get("backups") or [])
                if isinstance(item, str) and valid_ipv4(item) and item != ip
            ][:DEFAULT_MAX_BACKUPS],
            "latency_ms": float(value.get("latency_ms") or 0),
            "updated": int(value.get("updated") or time.time()),
        }
    _write_mapping(state_root, {
        "schema": SCHEMA,
        "updated": int(time.time()),
        "hosts": normalized,
    })


def valid_ipv4(value: str) -> bool:
    if not isinstance(value, str) or not _IPV4_RE.fullmatch(value):
        return False
    parts = value.split(".")
    try:
        return all(0 <= int(part) <= 255 for part in parts)
    except ValueError:
        return False


def parse_vless_host(uri: str) -> str:
    if not isinstance(uri, str) or not uri.startswith("vless://"):
        return ""
    try:
        parsed = urlsplit(uri)
        return (parsed.hostname or "").lower()
    except ValueError:
        return ""


def rewrite_vless_ip(uri: str, ip: str) -> str:
    """Replace only the VLESS address with an IP, preserving domain SNI/Host."""
    if not isinstance(uri, str) or not uri.startswith("vless://"):
        return ""
    if not valid_ipv4(ip):
        return ""
    try:
        parsed = urlsplit(uri)
        host = parsed.hostname or ""
        port = parsed.port or 443
        if not host:
            return ""
        userinfo = ""
        if parsed.username is not None:
            userinfo = quote(parsed.username, safe="")
            if parsed.password is not None:
                userinfo += ":" + quote(parsed.password, safe="")
            userinfo += "@"
        query = parsed.query
        path = parsed.path
        fragment = unquote(parsed.fragment) if parsed.fragment else ""
        if fragment and not fragment.endswith("-IP"):
            fragment = f"{fragment}-IP"
        new_fragment = (
            "#" + quote(fragment, safe="-._~") if fragment else ""
        )
        return (
            f"vless://{userinfo}{ip}:{port}{path}"
            f"{'?' + query if query else ''}{new_fragment}"
        )
    except ValueError:
        return ""


def _extra_candidates(host: str) -> list[str]:
    result: list[str] = []
    lowered = host.lower()
    for suffix, values in DEFAULT_EXTRA_IPS.items():
        if lowered.endswith("." + suffix) or lowered == suffix:
            result.extend(values)
    env = os.environ.get("VPN_IPSCAN_EXTRA_IPS", "")
    for token in env.split(","):
        token = token.strip()
        if valid_ipv4(token):
            result.append(token)
    return result


def resolve_candidates(host: str, previous: dict | None = None) -> list[str]:
    candidates: list[str] = []
    if previous:
        ip = previous.get("ip")
        if isinstance(ip, str) and valid_ipv4(ip):
            candidates.append(ip)
        for item in previous.get("backups") or []:
            if isinstance(item, str) and valid_ipv4(item):
                candidates.append(item)
    try:
        infos = socket.getaddrinfo(host, 443, socket.AF_INET, socket.SOCK_STREAM)
    except OSError:
        infos = []
    for info in infos:
        try:
            ip = info[4][0]
        except (IndexError, TypeError):
            continue
        if valid_ipv4(ip):
            candidates.append(ip)
    candidates.extend(_extra_candidates(host))
    seen: set[str] = set()
    ordered: list[str] = []
    for ip in candidates:
        if ip not in seen:
            seen.add(ip)
            ordered.append(ip)
    return ordered


def probe_ip(host: str, ip: str, timeout: float = DEFAULT_TIMEOUT) -> dict:
    """Verify TCP, TLS certificate/SNI, and HTTP edge response for one IP."""
    started = time.monotonic()
    result = {
        "host": host, "ip": ip, "ok": False, "code": 0,
        "latency_ms": 0.0, "error": "",
    }
    sock = None
    tls = None
    try:
        sock = socket.create_connection((ip, 443), timeout=timeout)
        context = ssl.create_default_context()
        tls = context.wrap_socket(sock, server_hostname=host)
        tls.settimeout(timeout)
        request = (
            f"GET /healthz HTTP/1.1\r\n"
            f"Host: {host}\r\n"
            f"User-Agent: g2ray-ipscan/1.0\r\n"
            f"Accept: */*\r\n"
            f"Connection: close\r\n\r\n"
        )
        tls.sendall(request.encode("ascii", "strict"))
        raw = tls.recv(512)
        first = raw.splitlines()[0].decode("latin1", "replace") if raw else ""
        m = re.match(r"HTTP/\d(?:\.\d)?\s+(\d{3})", first)
        code = int(m.group(1)) if m else 0
        result["code"] = code
        result["latency_ms"] = round((time.monotonic() - started) * 1000, 1)
        if 200 <= code < 500:
            result["ok"] = True
        else:
            result["error"] = f"HTTP {code or 'invalid response'}"
    except Exception as exc:  # noqa: BLE001 - probe failure is data
        result["error"] = str(exc)[:160]
        result["latency_ms"] = round((time.monotonic() - started) * 1000, 1)
    finally:
        for obj in (tls, sock):
            if obj is not None:
                try:
                    obj.close()
                except OSError:
                    pass
    if not result["ok"]:
        # Some srv.us gRPC hostnames only accept HTTP/2 prior-knowledge on the
        # edge; use curl as a second verifier before declaring the IP dead.
        fallback = _probe_ip_http2(host, ip, timeout)
        if fallback.get("ok"):
            return fallback
    return result


def _probe_ip_http2(host: str, ip: str, timeout: float = DEFAULT_TIMEOUT) -> dict:
    curl = shutil.which("curl")
    result = {
        "host": host, "ip": ip, "ok": False, "code": 0,
        "latency_ms": 0.0, "error": "",
    }
    if not curl:
        return result
    started = time.monotonic()
    try:
        proc = subprocess.run(
            [
                curl, "-sS", "-o", os.devnull,
                "--max-time", str(timeout),
                "--resolve", f"{host}:443:{ip}",
                "--no-alpn", "--http2-prior-knowledge",
                "-w", "%{http_code}",
                f"https://{host}/",
            ],
            capture_output=True, text=True, timeout=timeout + 2,
            env={k: v for k, v in os.environ.items()
                 if k.lower() not in ("http_proxy", "https_proxy", "all_proxy")},
        )
        code = int((proc.stdout or "0").strip() or 0)
        result["code"] = code
        result["latency_ms"] = round((time.monotonic() - started) * 1000, 1)
        if proc.returncode == 0 and 100 <= code < 500:
            result["ok"] = True
        else:
            result["error"] = (proc.stderr or f"HTTP {code}")[:160]
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        result["error"] = str(exc)[:160]
        result["latency_ms"] = round((time.monotonic() - started) * 1000, 1)
    return result


def probe_host(host: str, previous: dict | None = None,
               timeout: float = DEFAULT_TIMEOUT) -> dict | None:
    candidates = resolve_candidates(host, previous)
    if not candidates:
        return None
    results: list[dict] = []
    workers = min(8, len(candidates))
    with concurrent.futures.ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {
            pool.submit(probe_ip, host, ip, timeout): ip for ip in candidates
        }
        for future in concurrent.futures.as_completed(futures):
            try:
                result = future.result()
            except Exception:
                continue
            if result.get("ok"):
                results.append(result)
    if not results:
        return None
    results.sort(key=lambda r: (float(r["latency_ms"]), r["ip"]))
    active = results[0]
    backups = [r["ip"] for r in results[1:1 + DEFAULT_MAX_BACKUPS]]
    return {
        "ip": active["ip"],
        "backups": backups,
        "latency_ms": active["latency_ms"],
        "updated": int(time.time()),
    }


def scan_hosts(
    state_root: Path | str,
    hosts: list[str] | set[str],
    *,
    previous: dict | None = None,
    force: bool = False,
    timeout: float = DEFAULT_TIMEOUT,
) -> tuple[dict, bool]:
    """Scan every host and persist changed clean-IP mappings."""
    previous = previous or load_mappings(state_root)
    old_hosts = previous.get("hosts") if isinstance(previous.get("hosts"), dict) else {}
    wanted = sorted({str(h).strip().lower() for h in hosts if str(h).strip()})
    clean: dict[str, dict] = {}
    changed = False
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, max(1, len(wanted)))) as pool:
        futures = {
            pool.submit(probe_host, host, old_hosts.get(host), timeout): host
            for host in wanted
        }
        for future in concurrent.futures.as_completed(futures):
            host = futures[future]
            try:
                found = future.result()
            except Exception:
                found = None
            if found:
                previous_entry = old_hosts.get(host)
                if (
                    isinstance(previous_entry, dict)
                    and previous_entry.get("ip") == found.get("ip")
                    and previous_entry.get("backups") == found.get("backups")
                ):
                    found = {
                        **found,
                        "updated": int(previous_entry.get("updated") or found["updated"]),
                    }
                clean[host] = found
    old_clean = {
        h: v for h, v in old_hosts.items() if h in wanted
    }
    if clean != old_clean:
        changed = True
    if changed or force:
        save_mappings(state_root, {"hosts": clean})
    return {"schema": SCHEMA, "updated": int(time.time()), "hosts": clean}, changed


def collect_hosts(
    state_root: Path | str,
    workspace: Path | str,
    slots: list,
    meta: dict | None = None,
) -> list[str]:
    """Collect all public domains currently used by links in this Codespace."""
    from . import direct, gateway

    hosts: set[str] = set()
    try:
        value = direct.read_hostname(Path(workspace))
        if value:
            hosts.add(value.lower())
    except Exception:
        pass
    for slot in slots or []:
        try:
            value = gateway.read_hostname(slot)
            if value:
                hosts.add(value.lower())
        except Exception:
            pass
    if isinstance(meta, dict):
        public = meta.get("public") if isinstance(meta.get("public"), dict) else {}
        hosts_map = public.get("hosts") if isinstance(public.get("hosts"), dict) else {}
        for value in hosts_map.values():
            if isinstance(value, str) and value:
                hosts.add(value.lower())
        cloud = meta.get("cloudflared") if isinstance(meta.get("cloudflared"), dict) else {}
        routes = cloud.get("routes") if isinstance(cloud.get("routes"), dict) else {}
        for value in routes.values():
            if isinstance(value, str) and value:
                hosts.add(value.lower())
    return sorted(hosts)


def scan_current(
    state_root: Path | str,
    workspace: Path | str,
    slots: list,
    meta: dict | None = None,
    *,
    force: bool = False,
    timeout: float = DEFAULT_TIMEOUT,
) -> tuple[dict, bool]:
    hosts = collect_hosts(state_root, workspace, slots, meta)
    return scan_hosts(state_root, hosts, force=force, timeout=timeout)


def active_ip(state_root: Path | str, host: str) -> str:
    mappings = load_mappings(state_root)
    value = (mappings.get("hosts") or {}).get(str(host).lower())
    if isinstance(value, dict) and isinstance(value.get("ip"), str):
        return value["ip"]
    return ""


def rewrite_links_ips(
    state_root: Path | str,
    links: list[str],
) -> list[str]:
    """Return IP variants for every link whose domain has a clean IP."""
    mappings = load_mappings(state_root)
    hosts = mappings.get("hosts") if isinstance(mappings.get("hosts"), dict) else {}
    result: list[str] = []
    for uri in links:
        host = parse_vless_host(uri)
        entry = hosts.get(host) if host else None
        if not isinstance(entry, dict):
            continue
        variant = rewrite_vless_ip(uri, str(entry.get("ip") or ""))
        if variant:
            result.append(variant)
    return result


def run_ip_health_loop(
    state_root: Path | str,
    workspace: Path | str,
    slots_provider,
    stop,
    log=print,
    *,
    interval: float = 30.0,
) -> None:
    """Background monitor: probe/replace dead clean IPs and refresh links."""
    from . import enhanced, links

    while not stop.is_set():
        try:
            slots = slots_provider() if callable(slots_provider) else list(slots_provider or [])
            meta = read_json(Path(state_root) / "enhanced" / "meta.json", {})
            if not isinstance(meta, dict):
                meta = {}
            mappings, changed = scan_current(
                state_root, workspace, slots, meta, timeout=DEFAULT_TIMEOUT,
            )
            if changed:
                try:
                    enhanced.refresh_enhanced_links(workspace, slots, state_root)
                except Exception as exc:  # noqa: BLE001
                    log(f"[ipscan] enhanced refresh failed: {exc}")
                try:
                    links.write_all_links(workspace, slots)
                except Exception as exc:  # noqa: BLE001
                    log(f"[ipscan] legacy link refresh failed: {exc}")
                log(
                    "[ipscan] refreshed clean IP mappings for "
                    f"{len(mappings.get('hosts') or {})} host(s)"
                )
        except Exception as exc:  # noqa: BLE001 - supervision must survive
            log(f"[ipscan] health cycle failed: {exc}")
        stop.wait(interval)
