"""Psiphon egress provider.

Each configured Psiphon region runs its own ``psiphon-tunnel-core`` process
with a local SOCKS proxy.  The public bootstrap values below are the public
client identifiers shipped inside every official Psiphon client; they are not
user secrets.  A region is advertised only after a real request through its
SOCKS proxy succeeds and the observed exit country matches the requested
region.
"""

from __future__ import annotations

import base64
import hashlib
import http.server
import json
import os
import shutil
import signal
import socket
import socketserver
import subprocess
import threading
import time
import urllib.request
from pathlib import Path

from . import geo
from .catalog import country_name, valid_country_code
from .config import DEFAULT_STATE_ROOT, make_slot
from .state import append_event, read_dict, read_json, write_json, write_text

# Public Psiphon client bootstrap values (also used by public Psiphon clients).
PSIPHON_PROPAGATION_CHANNEL_ID = "92AACC5BABE0944C"
PSIPHON_SPONSOR_ID = "1BC527D3D09985CF"
PSIPHON_SERVER_LIST_SIGNATURE_KEY = (
    "MIICIDANBgkqhkiG9w0BAQEFAAOCAg0AMIICCAKCAgEAt7Ls+/39r+T6zNW7GiVpJfzq/xvL9SBH5rIFnk0RX"
    "YEYavax3WS6HOD35eTAqn8AniOwiH+DOkvgSKF2caqk/y1dfq47Pdymtwzp9ikpB1C5OfAysXzBiwVJlCdajBKv"
    "BZDerV1cMvRzCKvKwRmvDmHgphQQ7WfXIGbRbmmk6opMBh3roE42KcotLFtqp0RRwLtcBRNtCdsrVsjiI1Lqz/lH"
    "+T61sGjSjQ3CHMuZYSQJZo/KrvzgQXpkaCTdbObxHqb6/+i1qaVOfEsvjoiyzTxJADvSytVtcTjijhPEV6XskJVH"
    "E1Zgl+7rATr/pDQkw6DPCNBS1+Y6fy7GstZALQXwEDN/qhQI9kWkHijT8ns+i1vGg00Mk/6J75arLhqcodWsdeG"
    "/M/moWgqQAnlZAGVtJI1OgeF5fsPpXu4kctOfuZlGjVZXQNW34aOzm8r8S0eVZitPlbhcPiR4gT/aSMz/wd8lZlz"
    "ZYsje/Jr8u/YtlwjjreZrGRmG8KMOzukV3lLmMppXFMvl4bxv6YFEmIuTsOhbLTwFgh7KYNjodLj/LsqRVfwz31P"
    "gWQFTEPICV7GCvgVlPRxnofqKSjgTWI4mxDhBpVcATvaoBl1L/6WLbFvBsoAUBItWwctO2xalKxF5szhGm8lcco"
    "c5MZr8kfE0uxMgsxz4er68iCID+rsCAQM="
)
PSIPHON_SERVER_LIST_URLS = (
    "https://s3.amazonaws.com/psiphon/web/mjr4-p23r-puwl/server_list_compressed",
    "https://www.blogsfmcancercitizen.com/web/mjr4-p23r-puwl/server_list_compressed",
    "https://www.herbxdiiincorporated.com/web/mjr4-p23r-puwl/server_list_compressed",
    "https://www.xydiamonddbexpert.com/web/mjr4-p23r-puwl/server_list_compressed",
)
PSIPHON_REGIONS_DEFAULT = ("US", "DE", "NL", "CA", "GB", "FR", "JP", "SG", "CH", "AT", "SE")
PSIPHON_BINARY_URL = (
    "https://raw.githubusercontent.com/Psiphon-Labs/psiphon-tunnel-core-binaries/"
    "master/linux/psiphon-tunnel-core-x86_64"
)
PSIPHON_BINARY_SHA256 = "1bc1bffba94284562e3387e45be184ccfc9edbd753da6f9d058d4c9c167e3cfb"
START_TIMEOUT = 60.0
CHECK_EVERY = 10.0
FAIL_BACKOFF = 30.0
MAX_BACKOFF = 600.0


def regions_from_env() -> list[str]:
    raw = os.environ.get("PSIPHON_REGIONS")
    if raw is None:
        values = PSIPHON_REGIONS_DEFAULT
    else:
        values = tuple(
            item.strip().upper() for item in raw.split(",") if item.strip()
        )
    return [code for code in values if valid_country_code(code)]


def enabled() -> bool:
    value = os.environ.get("PSIPHON_ENABLED", "1").strip().lower()
    return value not in ("0", "false", "no", "off")


def binary_path(state_root: Path | str | None = None) -> str:
    explicit = os.environ.get("PSIPHON_BIN", "").strip()
    candidates = []
    if explicit:
        candidates.append(explicit)
    which = shutil.which("psiphon-tunnel-core")
    if which:
        candidates.append(which)
    candidates.append("/usr/local/bin/psiphon-tunnel-core")
    if state_root is not None:
        candidates.append(str(Path(state_root) / "bin" / "psiphon-tunnel-core"))
    for path in candidates:
        if path and os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    return ""


def ensure_binary(state_root: Path | str, log=None) -> tuple[str, str]:
    """Return an installed Psiphon binary path, downloading the pinned build."""
    found = binary_path(state_root)
    if found:
        return found, ""
    target = Path(state_root) / "bin" / "psiphon-tunnel-core"
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        os.chmod(target.parent, 0o700)
        tmp = target.with_suffix(".tmp")
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        req = urllib.request.Request(
            PSIPHON_BINARY_URL,
            headers={"User-Agent": "g2ray-vpn-gate/1.0"},
        )
        with opener.open(req, timeout=90) as resp, open(tmp, "wb") as fh:
            shutil.copyfileobj(resp, fh)
        digest = hashlib.sha256(tmp.read_bytes()).hexdigest()
        if digest != PSIPHON_BINARY_SHA256:
            tmp.unlink(missing_ok=True)
            return "", f"psiphon binary checksum mismatch: {digest}"
        os.chmod(tmp, 0o755)
        os.replace(tmp, target)
        if log is not None:
            log(f"[psiphon] installed pinned binary at {target}")
        return str(target), ""
    except Exception as exc:  # noqa: BLE001
        try:
            target.with_suffix(".tmp").unlink(missing_ok=True)
        except OSError:
            pass
        return "", f"psiphon binary unavailable: {str(exc)[:160]}"


def _url_entry(url: str) -> dict:
    return {
        "URL": base64.b64encode(url.encode()).decode(),
        "OnlyAfterAttempts": 0,
        "SkipVerify": False,
    }


def _clean_env() -> dict:
    drop = {
        "http_proxy", "https_proxy", "all_proxy",
        "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY",
    }
    return {k: v for k, v in os.environ.items() if k not in drop}


def build_config(
    slot,
    *,
    region: str | None = None,
    socks_port: int | None = None,
    http_port: int | None = None,
    data_dir: Path | str | None = None,
    log_file: Path | str | None = None,
    establish_timeout: int = START_TIMEOUT,
    server_list_url: str = "",
) -> dict:
    region = (region or slot.country).upper()
    state_dir = Path(slot.state_dir)
    data_dir = Path(data_dir) if data_dir else state_dir / "psiphon-data"
    socks_port = int(socks_port if socks_port is not None else slot.socks_port)
    http_port = int(
        http_port if http_port is not None else 15000 + int(slot.index)
    )
    log_file = Path(log_file) if log_file else state_dir / "psiphon.log"
    if server_list_url:
        server_urls = (server_list_url,)
        osl_urls = (server_list_url.rsplit("/", 1)[0] + "/osl",)
    else:
        server_urls = PSIPHON_SERVER_LIST_URLS
        osl_urls = tuple(
            url.replace("/server_list_compressed", "/osl")
            for url in PSIPHON_SERVER_LIST_URLS
        )
    urls = [_url_entry(url) for url in server_urls]
    config = {
        "PropagationChannelId": PSIPHON_PROPAGATION_CHANNEL_ID,
        "SponsorId": PSIPHON_SPONSOR_ID,
        "RemoteServerListSignaturePublicKey": PSIPHON_SERVER_LIST_SIGNATURE_KEY,
        "RemoteServerListURLs": urls,
        "ObfuscatedServerListRootURLs": [_url_entry(url) for url in osl_urls],
        "ServerEntrySignaturePublicKey": "sHuUVTWaRyh5pZwy4UguSgkwmBe0EHtJJkoF5WrxmvA=",
        "ExchangeObfuscationKey": "DpXzloJk1Hw6aSzmKKky0xcahsEHubch81Mi6K0XMlU=",
        "EgressRegion": region,
        "DisableReplay": True,
        "LocalSocksProxyPort": socks_port,
        "LocalHttpProxyPort": http_port,
        "DataRootDirectory": str(data_dir),
        "DataStoreDirectory": str(data_dir),
        "RemoteServerListDownloadFilename": "remote_server_list",
        "ClientVersion": "3",
        "ClientPlatform": "Linux",
        "TunnelWholeDevice": 0,
        "EmitDiagnosticNotices": True,
        "EstablishTunnelTimeoutSeconds": max(5, int(establish_timeout)),
        "LogFilename": str(log_file),
        # The systemd-resolved stub can rewrite DNS question casing; use a
        # public alternate resolver and disable QName case matching so the
        # Psiphon resolver works reliably inside Codespaces.
        "DNSResolverAlternateServers": ["8.8.8.8:53", "1.1.1.1:53"],
        "DNSResolverPreferAlternateServerProbability": 1.0,
        "DNSResolverQNameRandomizeCasingProbability": 0.0,
        "DNSResolverQNameMustMatchProbability": 0.0,
    }
    return config


class _QuietHandler(http.server.BaseHTTPRequestHandler):
    server_version = "g2ray-psiphon-mirror/1.0"
    server_list: bytes = b""

    def do_HEAD(self):
        self._serve(head=True)

    def do_GET(self):
        self._serve(head=False)

    def _serve(self, head: bool):
        if self.path.split("?", 1)[0] != "/server_list_compressed":
            self.send_response(404)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = self.__class__.server_list
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("ETag", '"g2ray-psiphon-server-list"')
        self.end_headers()
        if not head:
            self.wfile.write(body)

    def log_message(self, *args):
        return


class _ThreadingHTTPServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


class PsiphonMirror:
    """Local mirror for the signed public Psiphon server list.

    The tunnel core's built-in downloader can fail in restricted/CI networks
    while ordinary HTTPS works; fetching the signed package ourselves and
    serving it over loopback makes bootstrap deterministic and still verified
    by the tunnel core with the public signature key.
    """

    _instances: dict[str, "PsiphonMirror"] = {}
    _lock = threading.Lock()
    SERVER_LIST_TTL = 6 * 3600.0

    def __init__(self, state_root: Path | str):
        self.state_root = Path(state_root)
        self.root = self.state_root / "psiphon-mirror"
        self.server_list_path = self.root / "server_list_compressed"
        self.server: _ThreadingHTTPServer | None = None
        self.port = 0

    @classmethod
    def get(cls, state_root: Path | str) -> "PsiphonMirror | None":
        key = str(Path(state_root).resolve())
        with cls._lock:
            inst = cls._instances.get(key)
            if inst is None:
                inst = cls(key)
                cls._instances[key] = inst
            if inst.ensure():
                return inst
            return None

    def _load_cached(self) -> bytes:
        try:
            data = self.server_list_path.read_bytes()
            if data:
                return data
        except OSError:
            pass
        return b""

    def ensure(self, force: bool = False) -> bool:
        cached = self._load_cached()
        fresh = False
        try:
            age = time.time() - self.server_list_path.stat().st_mtime
            fresh = age < self.SERVER_LIST_TTL
        except OSError:
            fresh = False
        data = cached
        if force or not fresh or len(cached) < 1024:
            fetched = self._download()
            if fetched:
                self.root.mkdir(parents=True, exist_ok=True)
                os.chmod(self.root, 0o700)
                tmp = self.server_list_path.with_suffix(".tmp")
                tmp.write_bytes(fetched)
                os.chmod(tmp, 0o600)
                os.replace(tmp, self.server_list_path)
                data = fetched
        if not data:
            return False
        if self.server is None or self.port <= 0:
            handler = type("PsiphonMirrorHandler", (_QuietHandler,), {"server_list": data})
            try:
                self.server = _ThreadingHTTPServer(("127.0.0.1", 0), handler)
                self.port = int(self.server.server_address[1])
                threading.Thread(
                    target=self.server.serve_forever,
                    name="psiphon-mirror",
                    daemon=True,
                ).start()
            except OSError:
                self.server = None
                self.port = 0
                return False
        else:
            # Refresh class-level body for a new server list.
            self.server.RequestHandlerClass.server_list = data
        return True

    def _download(self) -> bytes:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        for url in PSIPHON_SERVER_LIST_URLS:
            try:
                req = urllib.request.Request(
                    url, headers={"User-Agent": "g2ray-vpn-gate/1.0"},
                )
                with opener.open(req, timeout=30) as resp:
                    data = resp.read()
                if len(data) > 1024:
                    return data
            except Exception:  # noqa: BLE001 - try next mirror URL
                continue
        return b""

    @property
    def server_list_url(self) -> str:
        return f"http://127.0.0.1:{self.port}/server_list_compressed"

    @property
    def osl_root_url(self) -> str:
        return f"http://127.0.0.1:{self.port}/osl"


class PsiphonEngine:
    """Supervise one Psiphon region process and publish its verified egress."""

    def __init__(self, slot, *, log=print, binary: str | None = None):
        self.slot = slot
        self.log = log
        self.slot.ensure()
        self._binary = binary or ""
        self.started_at = 0.0
        self.retry_after = 0.0
        self.attempts = 0
        self.failures = 0
        self.last_ok = 0.0

    @property
    def state_dir(self) -> Path:
        return Path(self.slot.state_dir)

    @property
    def data_dir(self) -> Path:
        return self.state_dir / "psiphon-data"

    @property
    def config_path(self) -> Path:
        return self.state_dir / "psiphon.config"

    @property
    def log_path(self) -> Path:
        return self.state_dir / "psiphon.log"

    @property
    def pid_path(self) -> Path:
        return self.state_dir / "psiphon.pid"

    def _status(self) -> dict:
        return read_dict(self.slot.status_json)

    def set_state(self, state: str, reason: str, **extra) -> None:
        status = self._status()
        status.update({
            "country": self.slot.country,
            "slot": self.slot.node_slug,
            "node": self.slot.node_key,
            "provider": "psiphon",
            "state": state,
            "reason": reason,
            "updated": int(time.time()),
            **extra,
        })
        write_json(self.slot.status_json, status)
        append_event(
            self.slot.state_dir / "events.jsonl",
            {"event": state, "country": self.slot.country,
             "provider": "psiphon", "reason": reason, **extra},
        )

    def clear_current(self) -> None:
        self.slot.current_json.unlink(missing_ok=True)

    def _write_current(self, exit_ip: str) -> None:
        write_json(self.slot.current_json, {
            "country": self.slot.country,
            "ip": exit_ip,
            "provider": "psiphon",
            "region": self.slot.country,
            "node": self.slot.node_key,
            "fingerprint": f"psiphon:{self.slot.country}:{exit_ip}",
            "started_at": int(time.time()),
            "socks_port": self.slot.socks_port,
        })

    def pid(self) -> int:
        try:
            pid = int(self.pid_path.read_text().strip())
        except (OSError, ValueError):
            return 0
        if pid <= 0:
            return 0
        try:
            os.kill(pid, 0)
        except OSError:
            return 0
        try:
            cmdline = Path(f"/proc/{pid}/cmdline").read_bytes().replace(b"\0", b" ").decode(
                "utf-8", "replace"
            )
        except OSError:
            return 0
        config = str(self.config_path.resolve())
        return pid if ("psiphon" in cmdline.lower() and config in cmdline) else 0

    def stop_process(self, timeout: float = 5.0) -> None:
        pid = self.pid()
        if pid > 0:
            try:
                os.kill(pid, signal.SIGTERM)
            except OSError:
                pass
            deadline = time.time() + timeout
            while time.time() < deadline:
                try:
                    os.kill(pid, 0)
                except OSError:
                    break
                time.sleep(0.2)
            else:
                try:
                    os.kill(pid, signal.SIGKILL)
                except OSError:
                    pass
        self.pid_path.unlink(missing_ok=True)

    def _resolve_binary(self) -> tuple[str, str]:
        if self._binary and os.path.isfile(self._binary):
            return self._binary, ""
        path, reason = ensure_binary(self.slot.state_root, self.log)
        self._binary = path
        return path, reason

    def _write_config(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.data_dir, 0o700)
        mirror = PsiphonMirror.get(self.slot.state_root)
        config = build_config(
            self.slot,
            data_dir=self.data_dir,
            log_file=self.log_path,
            server_list_url=mirror.server_list_url if mirror else "",
        )
        self.state_dir.mkdir(parents=True, exist_ok=True)
        os.chmod(self.state_dir, 0o700)
        write_json(self.config_path, config, mode=0o600)

    def start_process(self) -> bool:
        binary, reason = self._resolve_binary()
        if not binary:
            self.set_state("FAIL_CLOSED", reason or "psiphon binary unavailable")
            return False
        self._write_config()
        self.log_path.touch(mode=0o600, exist_ok=True)
        os.chmod(self.log_path, 0o600)
        with open(self.log_path, "ab") as log_fh:
            try:
                proc = subprocess.Popen(
                    [
                        binary, "-config", str(self.config_path),
                        "-dataRootDirectory", str(self.data_dir),
                    ],
                    stdin=subprocess.DEVNULL,
                    stdout=log_fh,
                    stderr=subprocess.STDOUT,
                    start_new_session=True,
                    env=_clean_env(),
                )
            except OSError as exc:
                self.set_state("FAIL_CLOSED", f"psiphon start failed: {exc}")
                return False
        write_text(self.pid_path, f"{proc.pid}\n", mode=0o600)
        self.started_at = time.time()
        return True

    def socks_open(self, timeout: float = 1.0) -> bool:
        try:
            with socket.create_connection(
                ("127.0.0.1", self.slot.socks_port), timeout=timeout,
            ):
                return True
        except OSError:
            return False

    def probe_exit(self, timeout: float = 8.0) -> dict:
        ok, country, ip, error = geo.probe_via_socks(
            f"127.0.0.1:{self.slot.socks_port}", timeout=timeout,
        )
        return {
            "ok": ok,
            "ip": ip,
            "country": country,
            "error": error,
        }

    def _fail(self, reason: str, *, restart: bool = False) -> None:
        if restart:
            self.stop_process()
        self.clear_current()
        now = time.time()
        self.attempts += 1
        delay = min(FAIL_BACKOFF * (2 ** max(0, self.attempts - 1)), MAX_BACKOFF)
        self.retry_after = now + delay
        self.started_at = 0.0
        self.set_state("FAIL_CLOSED", reason)
        self.log(
            f"[psiphon {self.slot.country}] FAIL_CLOSED: {reason} "
            f"(retry in {int(delay)}s)"
        )

    def run_cycle(self) -> str:
        now = time.time()
        binary, reason = self._resolve_binary()
        if not binary:
            self.clear_current()
            self.set_state("FAIL_CLOSED", reason or "psiphon binary unavailable")
            return "FAIL_CLOSED"
        pid = self.pid()
        if not pid:
            if now < self.retry_after:
                self.clear_current()
                self.set_state("FAIL_CLOSED", str(self._status().get("reason") or "backoff"))
                return "FAIL_CLOSED"
            self.clear_current()
            if not self.start_process():
                return "FAIL_CLOSED"
            self.set_state("PROBING", "psiphon tunnel starting")
            # Wait briefly for the tunnel before requiring the next full cycle.
            deadline = time.time() + min(6.0, START_TIMEOUT)
            while time.time() < deadline:
                if not self.pid():
                    self._fail("psiphon process exited during startup", restart=True)
                    return "FAIL_CLOSED"
                probe = self.probe_exit(timeout=4.0)
                if probe["ok"] and probe["country"] == self.slot.country:
                    self.failures = 0
                    self.attempts = 0
                    self.retry_after = 0.0
                    self.last_ok = time.time()
                    self._write_current(probe["ip"])
                    self.set_state("HEALTHY", "ok", relay=probe["ip"])
                    self.log(
                        f"[psiphon {self.slot.country}] HEALTHY exit={probe['ip']} "
                        f"country={probe['country']}"
                    )
                    return "HEALTHY"
                time.sleep(1.0)
            return "PROBING"
        probe = self.probe_exit(timeout=8.0)
        if probe["ok"] and probe["country"] == self.slot.country:
            self.failures = 0
            self.attempts = 0
            self.retry_after = 0.0
            self.last_ok = time.time()
            self._write_current(probe["ip"])
            self.set_state("HEALTHY", "ok", relay=probe["ip"])
            return "HEALTHY"
        if not probe["ok"] and probe["country"] == "" and self.started_at:
            elapsed = time.time() - self.started_at
            if elapsed < START_TIMEOUT:
                self.set_state("PROBING", probe["error"] or "waiting for tunnel")
                return "PROBING"
        reason = (
            f"exit country mismatch: {probe['country']} != {self.slot.country}"
            if probe["ok"] and probe["country"] != self.slot.country
            else (probe["error"] or "psiphon health failed")
        )
        self.failures += 1
        if self.failures >= 2:
            self._fail(reason, restart=True)
            return "FAIL_CLOSED"
        self.clear_current()
        self.set_state("DEGRADED", reason)
        self.log(f"[psiphon {self.slot.country}] DEGRADED: {reason}")
        return "DEGRADED"

    def loop(self, stop_when=None) -> None:
        while not (stop_when and stop_when()):
            try:
                self.run_cycle()
            except Exception as exc:  # noqa: BLE001
                self.log(f"[psiphon {self.slot.country}] cycle error: {exc}")
                try:
                    self._fail(f"cycle error: {exc}", restart=True)
                except Exception:  # noqa: BLE001
                    pass
            for _ in range(int(CHECK_EVERY)):
                if stop_when and stop_when():
                    return
                time.sleep(1.0)

    def stop(self) -> None:
        self.stop_process()
        self.clear_current()
        self.set_state("STOPPED", reason="operator stop")


def discover_psiphon_slots(
    state_root: Path | str = DEFAULT_STATE_ROOT,
    *,
    workspace: Path | str | None = None,
    netns_prefix: str = "netns",
    subnet_base: str = "10.210.0.0/16",
    probe_subnet_base: str = "10.250.0.0/16",
    test_mode: bool = False,
    base_ports: dict[str, int] | None = None,
    tcp443_policy: str | None = None,
    allow_download: bool = False,
    log=None,
) -> list:
    if not enabled():
        return []
    root = Path(state_root)
    if not binary_path(root):
        if allow_download:
            binary, reason = ensure_binary(root, log=log)
            if not binary:
                if log is not None:
                    log(f"[psiphon] unavailable: {reason}")
                return []
        else:
            return []
    from .slots import allocate_index

    result = []
    for code in regions_from_env():
        key = f"psiphon-{code.lower()}"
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
            provider="psiphon",
            node_id=key,
            provider_label="Psiphon",
            socks_host="127.0.0.1",
        ))
    return result
