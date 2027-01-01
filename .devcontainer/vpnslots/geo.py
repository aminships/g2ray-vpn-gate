"""Geo/exit verification through a local SOCKS5 proxy."""

from __future__ import annotations

import json
import os
import shutil
import subprocess

ENDPOINTS = (
    ("https://ipinfo.io/json", "ip", "country"),
    ("https://ipwho.is/", "ip", "country_code"),
    ("https://ipapi.co/json/", "ip", "country_code"),
)


def _clean_env() -> dict:
    drop = {
        "http_proxy", "https_proxy", "all_proxy",
        "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
    }
    return {k: v for k, v in os.environ.items() if k not in drop}


def probe_via_socks(
    socks_target: str,
    timeout: float = 8.0,
) -> tuple[bool, str, str, str]:
    """Return (ok, country_code, ip, error) using public geo endpoints."""
    curl = shutil.which("curl")
    if not curl:
        return False, "", "", "curl not installed"
    errors = []
    for url, ip_key, country_key in ENDPOINTS:
        try:
            proc = subprocess.run(
                [
                    curl, "-sS", "--max-time", str(timeout),
                    "--socks5-hostname", socks_target, url,
                ],
                capture_output=True, text=True, timeout=timeout + 3,
                env=_clean_env(),
            )
            if proc.returncode != 0:
                errors.append((proc.stderr or "socks request failed").strip()[:120])
                continue
            data = json.loads(proc.stdout)
            if not isinstance(data, dict):
                errors.append("invalid geo response")
                continue
            ip = str(data.get(ip_key) or data.get("query") or "").strip()
            country = str(data.get(country_key) or "").strip().upper()
            if ip and country:
                return True, country, ip, ""
            if ip:
                errors.append("geo response missing country")
            else:
                errors.append("geo response missing ip")
        except Exception as exc:  # noqa: BLE001
            errors.append(str(exc)[:120])
    return False, "", "", "; ".join(errors)[-200:] or "geo probe failed"
