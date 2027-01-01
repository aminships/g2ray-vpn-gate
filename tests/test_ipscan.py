import base64
import json
import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock
from urllib.parse import parse_qs, unquote, urlsplit

from vpnslots import enhanced, ipscan, links, public_exposure, public_subscription
from vpnslots.config import make_slots
from vpnslots.state import read_json, write_json

UUID = "11111111-2222-3333-4444-555555555555"


def uri(host="a.srv.us", path="/w", label="srvus%20-%20United%20States%20-%20VLESS-WS-TLS"):
    return (
        f"vless://{UUID}@{host}:443?encryption=none&security=tls&sni={host}"
        f"&alpn=http%2F1.1&fp=chrome&type=ws&host={host}&path={path}#{label}"
    )


class IpScanTests(unittest.TestCase):
    def test_rewrite_replaces_only_address_and_appends_ip_label(self):
        original = uri()
        rewritten = ipscan.rewrite_vless_ip(original, "203.0.113.7")
        self.assertIn("@203.0.113.7:443?", rewritten)
        self.assertEqual(
            rewritten,
            original.replace("@a.srv.us:443", "@203.0.113.7:443")
            + "-IP",
        )
        parsed = urlsplit(rewritten)
        query = parse_qs(parsed.query)
        self.assertEqual(query["sni"], ["a.srv.us"])
        self.assertEqual(query["host"], ["a.srv.us"])
        self.assertTrue(
            unquote(parsed.fragment).endswith("VLESS-WS-TLS-IP"),
        )

    def test_invalid_uri_or_ip_returns_empty(self):
        self.assertEqual(ipscan.rewrite_vless_ip("https://x", "1.2.3.4"), "")
        self.assertEqual(ipscan.rewrite_vless_ip(uri(), "bad"), "")
        self.assertFalse(ipscan.valid_ipv4("999.1.1.1"))

    def test_probe_ip_verifies_tls_sni_and_http_status(self):
        class FakeTLS:
            def __init__(self, payload):
                self.payload = payload
                self.sent = b""
            def sendall(self, data):
                self.sent += data
            def recv(self, n):
                return self.payload
            def settimeout(self, timeout):
                pass
            def close(self):
                pass

        class FakeCtx:
            def __init__(self):
                self.server_hostname = None
            def wrap_socket(self, sock, server_hostname=None):
                self.server_hostname = server_hostname
                return FakeTLS(b"HTTP/1.1 200 OK\r\n\r\n")
        ctx = FakeCtx()
        fake_sock = mock.MagicMock()
        with mock.patch("vpnslots.ipscan.socket.create_connection", return_value=fake_sock), \
             mock.patch("vpnslots.ipscan.ssl.create_default_context", return_value=ctx):
            ok = ipscan.probe_ip("a.srv.us", "203.0.113.7")
        self.assertTrue(ok["ok"])
        self.assertEqual(ok["code"], 200)
        self.assertEqual(ctx.server_hostname, "a.srv.us")

        ctx2 = FakeCtx()
        ctx2.wrap_socket = lambda sock, server_hostname=None: FakeTLS(
            b"HTTP/1.1 502 Bad Gateway\r\n\r\n"
        )
        with mock.patch("vpnslots.ipscan.socket.create_connection", return_value=mock.MagicMock()), \
             mock.patch("vpnslots.ipscan.ssl.create_default_context", return_value=ctx2), \
             mock.patch("vpnslots.ipscan._probe_ip_http2", return_value={
                 "ok": False, "code": 0, "error": "x", "latency_ms": 0.0,
                 "host": "a.srv.us", "ip": "203.0.113.7",
             }):
            bad = ipscan.probe_ip("a.srv.us", "203.0.113.7")
        self.assertFalse(bad["ok"])

    def test_scan_picks_fastest_clean_ip_and_persists_backups(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            def fake_probe(host, ip, timeout):
                latency = {"203.0.113.1": 80.0, "203.0.113.2": 12.0,
                           "203.0.113.3": 30.0}.get(ip)
                if latency is None:
                    return {"host": host, "ip": ip, "ok": False, "code": 0,
                            "latency_ms": 0.0, "error": "dead"}
                return {"host": host, "ip": ip, "ok": True, "code": 200,
                        "latency_ms": latency, "error": ""}
            with mock.patch.object(
                ipscan, "resolve_candidates",
                return_value=["203.0.113.1", "203.0.113.2", "203.0.113.3"],
            ), mock.patch.object(ipscan, "probe_ip", side_effect=fake_probe):
                mappings, changed = ipscan.scan_hosts(root, ["a.srv.us"])
            self.assertTrue(changed)
            entry = mappings["hosts"]["a.srv.us"]
            self.assertEqual(entry["ip"], "203.0.113.2")
            self.assertEqual(entry["backups"], ["203.0.113.3", "203.0.113.1"])
            stored = ipscan.load_mappings(root)
            self.assertEqual(stored["hosts"]["a.srv.us"]["ip"], "203.0.113.2")

            # Active IP dies: failover selects best remaining and rewrites state.
            def failover_probe(host, ip, timeout):
                if ip == "203.0.113.2":
                    return {"host": host, "ip": ip, "ok": False, "code": 0,
                            "latency_ms": 0.0, "error": "dead"}
                latency = 20.0 if ip == "203.0.113.3" else 60.0
                return {"host": host, "ip": ip, "ok": True, "code": 200,
                        "latency_ms": latency, "error": ""}
            with mock.patch.object(
                ipscan, "resolve_candidates",
                return_value=["203.0.113.1", "203.0.113.2", "203.0.113.3"],
            ), mock.patch.object(ipscan, "probe_ip", side_effect=failover_probe):
                mappings2, changed2 = ipscan.scan_hosts(
                    root, ["a.srv.us"], previous=stored,
                )
            self.assertTrue(changed2)
            self.assertEqual(mappings2["hosts"]["a.srv.us"]["ip"], "203.0.113.3")

            # All IPs dead: mapping removed so dead IP links disappear.
            with mock.patch.object(
                ipscan, "resolve_candidates", return_value=["203.0.113.1"],
            ), mock.patch.object(
                ipscan, "probe_ip",
                return_value={"host": "a.srv.us", "ip": "203.0.113.1",
                              "ok": False, "code": 0, "latency_ms": 0.0,
                              "error": "dead"},
            ):
                mappings3, changed3 = ipscan.scan_hosts(root, ["a.srv.us"])
            self.assertEqual(mappings3["hosts"], {})
            self.assertTrue(changed3)
            self.assertEqual(ipscan.load_mappings(root)["hosts"], {})

    def test_legacy_links_append_ip_variant_when_mapping_exists(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "state"
            ws = Path(tmp) / "ws"
            ws.mkdir()
            slots = make_slots("JP", state_root=root, workspace=ws)
            slot = slots[0]
            slot.ensure()
            links.gateway.ensure_credentials(slot)
            slot.status_json.write_text(json.dumps({
                "country": "JP", "state": "HEALTHY",
                "updated": int(time.time()),
            }))
            slot.current_json.write_text(json.dumps({
                "country": "JP", "ip": "198.51.100.10",
            }))
            slot.hostname_file.write_text("jpnode.srv.us\n")
            direct_link = uri("direct.srv.us", label="srvus%20-%20Direct%20-%20VLESS-WS-TLS")
            ipscan.save_mappings(root, {"hosts": {
                "direct.srv.us": {"ip": "203.0.113.10", "backups": [], "latency_ms": 1},
                "jpnode.srv.us": {"ip": "203.0.113.11", "backups": [], "latency_ms": 1},
            }})
            with mock.patch("vpnslots.links.direct.direct_link", return_value=direct_link), \
                 mock.patch("vpnslots.links.gateway.tunnel_alive", return_value=True):
                lines = links.all_links(ws, slots)
            self.assertEqual(len(lines), 4)
            self.assertEqual(lines[0], direct_link)
            self.assertIn("#srvus%20-%20JP", lines[1].replace("Japan", "JP"))
            self.assertIn("@203.0.113.10:443?", lines[2])
            self.assertIn("@203.0.113.11:443?", lines[3])
            self.assertTrue(unquote(urlsplit(lines[2]).fragment).endswith("-IP"))

    def test_ip_health_loop_refreshes_links_when_mapping_changes(self):
        calls = {"scan": 0}
        class Stop:
            def __init__(self):
                self.waited = 0
            def is_set(self):
                return self.waited > 0
            def wait(self, interval):
                self.waited += 1
                return True
        def fake_scan(*args, **kwargs):
            calls["scan"] += 1
            return {"hosts": {"a.srv.us": {"ip": "203.0.113.9"}}}, True
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "state"
            ws = Path(tmp) / "ws"
            ws.mkdir()
            stop = Stop()
            with mock.patch.object(ipscan, "scan_current", side_effect=fake_scan), \
                 mock.patch("vpnslots.enhanced.refresh_enhanced_links") as enh, \
                 mock.patch("vpnslots.links.write_all_links") as legacy:
                ipscan.run_ip_health_loop(
                    root, ws, lambda: [], stop, log=lambda *_: None,
                    interval=0.1,
                )
            self.assertEqual(calls["scan"], 1)
            enh.assert_called_once()
            legacy.assert_called_once()


class IpArtifactIntegrationTests(unittest.TestCase):
    def test_public_links_and_subscription_include_domain_and_ip_variants(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "state"
            ws = Path(tmp) / "ws"
            ws.mkdir()
            slots = make_slots("US", state_root=root, workspace=ws)
            slot = slots[0]
            slot.ensure()
            enhanced._ensure_private_dir(enhanced.enhanced_root(root))
            paths = enhanced._paths(enhanced.enhanced_root(root))
            write_json(paths["credentials"], {
                "direct": {
                    "uuid": UUID,
                    "paths": {
                        "ws": "/ws-direct", "grpc": "/grpc-direct",
                        "httpupgrade": "/hu-direct", "xhttp": "/xhttp-direct",
                    },
                },
                "US": {
                    "uuid": UUID,
                    "paths": {
                        "ws": "/ws-us", "grpc": "/grpc-us",
                        "httpupgrade": "/hu-us", "xhttp": "/xhttp-us",
                    },
                },
            })
            write_json(slot.status_json, {
                "country": "US", "state": "HEALTHY",
                "updated": int(time.time()),
            })
            write_json(slot.current_json, {
                "country": "US", "ip": "198.51.100.10",
            })
            providers = {}
            for provider in ("srvus", "cloudflared", "tunnlgg"):
                providers[provider] = {
                    "requested": provider == "srvus",
                    "available": True,
                    "active": provider == "srvus",
                    "complete": provider == "srvus",
                    "hosts": {"http": "a.srv.us"} if provider == "srvus" else {},
                    "variants": ["ws-tls"],
                    "required_channels": ["http"],
                    "reason": "" if provider == "srvus" else "not requested",
                }
            meta = {
                "schema": "enhanced-links-v1",
                "generated": int(time.time()),
                "config": str(paths["server"]),
                "valid": True,
                "variants": ["ws-tls"],
                "omitted": [],
                "tls": {},
                "reality": {},
                "cloudflared": {},
                "port_map": {
                    "direct": {"ws-tls": 11400},
                    "US": {"ws-tls": 11410},
                },
                "public": {
                    "enabled": True,
                    "active": True,
                    "complete": True,
                    "requested": ["srvus"],
                    "proxy_ports": {"http1": 11500, "h2c": 11501, "tls_h2": 11502},
                    "hosts": {"srvus_http": "a.srv.us"},
                    "providers": providers,
                    "reason": "",
                    "health": {},
                },
            }
            ipscan.save_mappings(root, {"hosts": {
                "a.srv.us": {"ip": "203.0.113.50", "backups": [], "latency_ms": 5},
            }})
            with mock.patch("vpnslots.enhanced._slot_healthy", return_value=True):
                _, _, manifest = enhanced.write_enhanced_links(
                    ws, slots, root, meta=meta,
                )
            rows = manifest["public_nodes"]
            self.assertEqual(len(rows), 4)
            domain_rows = [r for r in rows if not r.get("ip_variant")]
            ip_rows = [r for r in rows if r.get("ip_variant")]
            self.assertEqual(len(domain_rows), 2)
            self.assertEqual(len(ip_rows), 2)
            for row in ip_rows:
                self.assertEqual(row["connect_host"], "203.0.113.50")
                self.assertIn("@203.0.113.50:443?", row["uri"])
                self.assertIn("sni=a.srv.us", row["uri"])
                self.assertIn("host=a.srv.us", row["uri"])
                self.assertTrue(row["label"].endswith("-IP"))
                if row["node"] == "us":
                    self.assertEqual(
                        row["label"], "srvus - United States - VLESS-WS-TLS-IP",
                    )
            srvus_file = (ws / "srvus-links.txt").read_text().splitlines()
            self.assertEqual(len(srvus_file), 4)
            self.assertEqual(
                [line for line in srvus_file if "@a.srv.us:443?" in line],
                [row["uri"] for row in domain_rows],
            )
            self.assertEqual(
                [line for line in srvus_file if "@203.0.113.50:443?" in line],
                [row["uri"] for row in ip_rows],
            )
            # Subscription payload contains domain and IP links in the same view.
            pub_paths = public_exposure.public_paths(enhanced.enhanced_root(root))
            tokens = read_json(pub_paths["subscription_tokens"], {})["tokens"]
            payload = (
                pub_paths["subscription_views"] / tokens["srvus"]
            ).read_text()
            decoded = base64.b64decode(payload).decode().splitlines()
            self.assertEqual(decoded, srvus_file)
            self.assertEqual(
                os.stat(pub_paths["subscription_views"] / tokens["srvus"]).st_mode & 0o777,
                0o600,
            )


if __name__ == "__main__":
    unittest.main()
