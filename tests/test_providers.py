import json
import os
import tempfile
import time
import unittest
import urllib.request
from pathlib import Path
from unittest import mock

from vpnslots import enhanced, gateway, labels, providers, psiphon, riseup
from vpnslots.config import make_slot
from vpnslots.state import read_json

UUID = "11111111-2222-3333-4444-555555555555"


class PsiphonTests(unittest.TestCase):
    def test_config_uses_public_bootstrap_values_and_dns_workaround(self):
        with tempfile.TemporaryDirectory() as tmp:
            slot = make_slot(
                "US", 45, state_root=Path(tmp), provider="psiphon",
                node_id="psiphon-us", provider_label="Psiphon",
                socks_host="127.0.0.1",
            )
            config = psiphon.build_config(slot)
        self.assertEqual(config["PropagationChannelId"], psiphon.PSIPHON_PROPAGATION_CHANNEL_ID)
        self.assertEqual(config["SponsorId"], psiphon.PSIPHON_SPONSOR_ID)
        self.assertTrue(config["RemoteServerListURLs"])
        self.assertEqual(config["EgressRegion"], "US")
        self.assertTrue(config["DisableReplay"])
        self.assertEqual(config["LocalSocksProxyPort"], slot.socks_port)
        self.assertEqual(config["LocalHttpProxyPort"], 15000 + slot.index)
        self.assertEqual(config["DNSResolverAlternateServers"], ["8.8.8.8:53", "1.1.1.1:53"])
        self.assertEqual(config["DNSResolverQNameMustMatchProbability"], 0.0)
        self.assertEqual(slot.node_key, "PSIPHON-US")
        self.assertEqual(slot.node_slug, "psiphon-us")
        self.assertEqual(slot.state_dir.name, "psiphon-us")
        self.assertEqual(slot.egress_label, "Psiphon")

    def test_build_config_uses_local_mirror_when_provided(self):
        with tempfile.TemporaryDirectory() as tmp:
            slot = make_slot(
                "DE", 46, state_root=Path(tmp), provider="psiphon",
                node_id="psiphon-de", provider_label="Psiphon",
                socks_host="127.0.0.1",
            )
            config = psiphon.build_config(
                slot, server_list_url="http://127.0.0.1:1234/server_list_compressed",
            )
        import base64
        url = base64.b64decode(config["RemoteServerListURLs"][0]["URL"]).decode()
        self.assertEqual(url, "http://127.0.0.1:1234/server_list_compressed")
        osl = base64.b64decode(
            config["ObfuscatedServerListRootURLs"][0]["URL"]
        ).decode()
        self.assertEqual(osl, "http://127.0.0.1:1234/osl")

    def test_mirror_serves_cached_signed_list_over_loopback(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            payload = b"x" * 4096
            with mock.patch.object(psiphon.PsiphonMirror, "_download", return_value=payload):
                mirror = psiphon.PsiphonMirror.get(root)
            self.assertIsNotNone(mirror)
            self.assertTrue(mirror.port > 0)
            with urllib.request.urlopen(mirror.server_list_url, timeout=5) as resp:
                self.assertEqual(resp.read(), payload)
            self.assertTrue(os.stat(mirror.server_list_path).st_mode & 0o777 == 0o600)
            if mirror.server:
                mirror.server.shutdown()
                mirror.server.server_close()
            psiphon.PsiphonMirror._instances.pop(str(root.resolve()), None)

    def test_engine_publishes_verified_country_and_fails_on_mismatch(self):
        with tempfile.TemporaryDirectory() as tmp:
            slot = make_slot(
                "US", 47, state_root=Path(tmp), provider="psiphon",
                node_id="psiphon-us", provider_label="Psiphon",
                socks_host="127.0.0.1",
            )
            engine = psiphon.PsiphonEngine(slot, log=lambda *_: None)
            with mock.patch.object(engine, "pid", return_value=1234), \
                 mock.patch.object(engine, "probe_exit", return_value={
                     "ok": True, "ip": "203.0.113.5", "country": "US", "error": "",
                 }):
                self.assertEqual(engine.run_cycle(), "HEALTHY")
            status = read_json(slot.status_json)
            current = read_json(slot.current_json)
            self.assertEqual(status["state"], "HEALTHY")
            self.assertEqual(status["provider"], "psiphon")
            self.assertEqual(current["ip"], "203.0.113.5")
            self.assertEqual(current["country"], "US")
            # Wrong country is never advertised and eventually fails closed.
            with mock.patch.object(engine, "pid", return_value=1234), \
                 mock.patch.object(engine, "stop_process"), \
                 mock.patch.object(engine, "probe_exit", return_value={
                     "ok": True, "ip": "203.0.113.6", "country": "CA", "error": "",
                 }):
                self.assertEqual(engine.run_cycle(), "DEGRADED")
                self.assertFalse(slot.current_json.exists())
                self.assertEqual(engine.run_cycle(), "FAIL_CLOSED")
            self.assertEqual(read_json(slot.status_json)["state"], "FAIL_CLOSED")
            self.assertGreater(engine.retry_after, time.time())

    def test_discover_psiphon_slots_uses_env_regions_and_stable_indices(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(
            os.environ, {"PSIPHON_REGIONS": "US,DE", "PSIPHON_ENABLED": "1"},
        ), mock.patch.object(psiphon, "binary_path", return_value="/bin/true"):
            first = psiphon.discover_psiphon_slots(Path(tmp))
            second = psiphon.discover_psiphon_slots(Path(tmp))
        self.assertEqual([s.node_key for s in first], ["PSIPHON-US", "PSIPHON-DE"])
        self.assertEqual(
            [s.index for s in first], [s.index for s in second],
        )
        self.assertEqual(len({s.index for s in first}), 2)
        by_key = {s.node_key: s for s in first}
        self.assertEqual(by_key["PSIPHON-US"].country_name, "United States")
        self.assertEqual(by_key["PSIPHON-US"].socks_host, "127.0.0.1")
        self.assertEqual(by_key["PSIPHON-US"].provider, "psiphon")

    def test_disabled_or_unavailable_psiphon_returns_no_slots(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch.dict(os.environ, {"PSIPHON_ENABLED": "0"}):
                self.assertEqual(psiphon.discover_psiphon_slots(Path(tmp)), [])
            with mock.patch.object(psiphon, "binary_path", return_value=""):
                self.assertEqual(psiphon.discover_psiphon_slots(Path(tmp)), [])


class RiseupTests(unittest.TestCase):
    EIP = {
        "gateways": [
            {
                "host": "vpn02-par.riseup.net", "ip_address": "51.159.197.108",
                "location": "Paris",
                "capabilities": {"transport": [{
                    "type": "openvpn", "ports": ["53", "80", "1194"],
                    "protocols": ["tcp", "udp"],
                }]},
            },
            {
                "host": "vpn10-mtl.riseup.net", "ip_address": "199.58.83.11",
                "location": "Montreal",
                "capabilities": {"transport": [{
                    "type": "openvpn", "ports": ["53", "1194"],
                    "protocols": ["tcp", "udp"],
                }]},
            },
        ],
        "locations": {
            "Paris": {"country_code": "FR", "name": "Paris"},
            "Montreal": {"country_code": "CA", "name": "Montreal"},
        },
    }

    def _catalog(self, root):
        payloads = {
            riseup.EIP_URL: json.dumps(self.EIP).encode(),
            riseup.CERT_URL: b"-----BEGIN RSA PRIVATE KEY-----\nX\n-----END RSA PRIVATE KEY-----\n",
            riseup.CA_URL: b"-----BEGIN CERTIFICATE-----\nX\n-----END CERTIFICATE-----\n",
        }
        return riseup.RiseupCatalog(root, ttl=3600, fetcher=lambda url: payloads[url])

    def test_catalog_parses_public_api_caches_private_files_and_builds_configs(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cat = self._catalog(root)
            data = cat.refresh()
            self.assertEqual(cat.countries(), ["CA", "FR"])
            self.assertEqual(len(cat.gateways_by_country(data)["FR"]), 1)
            self.assertEqual(os.stat(cat.cert_path).st_mode & 0o777, 0o600)
            self.assertEqual(os.stat(cat.ca_path).st_mode & 0o777, 0o600)
            candidates = cat.candidates_for("FR")
            self.assertEqual(len(candidates), 1)
            cand = candidates[0]
            self.assertEqual(cand.country, "FR")
            self.assertEqual(cand.ip, "51.159.197.108")
            self.assertEqual(cand.remote_port, 1194)
            self.assertIn("proto tcp4", cand.config_text)
            self.assertIn(f"ca {cat.ca_path}", cand.config_text)
            self.assertIn(f"cert {cat.cert_path}", cand.config_text)
            self.assertIn(f"key {cat.cert_path}", cand.config_text)
            self.assertIn("auth SHA512", cand.config_text)
            self.assertIn("data-ciphers AES-256-GCM", cand.config_text)

    def test_catalog_survives_api_outage_with_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cat = self._catalog(root)
            cat.refresh()
            def fail(url):
                raise RuntimeError("offline")
            cat2 = riseup.RiseupCatalog(root, ttl=0, fetcher=fail)
            data = cat2.refresh(force=True)
            self.assertIn("FR", cat2.gateways_by_country(data))
            self.assertIn("offline", cat2.last_error())

    def test_discover_riseup_slots_and_labels(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cat = self._catalog(root)
            with mock.patch.dict(os.environ, {"RISEUP_ENABLED": "1"}):
                slots = riseup.discover_riseup_slots(root, catalog=cat)
            self.assertEqual([s.node_key for s in slots], ["RISEUP-CA", "RISEUP-FR"])
            by_key = {s.node_key: s for s in slots}
            self.assertEqual(by_key["RISEUP-FR"].provider, "riseup")
            self.assertEqual(by_key["RISEUP-FR"].egress_label, "Riseup")
            self.assertEqual(by_key["RISEUP-FR"].country_name, "France")
            self.assertEqual(
                labels.make_label(
                    "srvus", "RISEUP-FR", "ws-tls",
                    country=by_key["RISEUP-FR"].country_name,
                    egress=by_key["RISEUP-FR"].egress_label,
                ),
                "srvus - France - Riseup - VLESS-WS-TLS",
            )

    def test_verify_exit_parses_real_request_result(self):
        with tempfile.TemporaryDirectory() as tmp:
            slot = make_slot(
                "FR", 48, state_root=Path(tmp), provider="riseup",
                node_id="riseup-fr", provider_label="Riseup",
            )
            proc = mock.MagicMock(returncode=0, stdout=json.dumps({
                "ip": "51.159.198.48", "country": "FR",
            }), stderr="")
            with mock.patch("vpnslots.riseup.shutil.which", return_value="/usr/bin/curl"), \
                 mock.patch("vpnslots.riseup.subprocess.run", return_value=proc):
                ok, country, ip = riseup.verify_exit(slot)
            self.assertTrue(ok)
            self.assertEqual(country, "FR")
            self.assertEqual(ip, "51.159.198.48")


class ProviderNodeIntegrationTests(unittest.TestCase):
    def test_provider_slots_have_unique_node_keys_ports_and_tunnel_routing(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            vpn = make_slot("US", 60, state_root=root)
            ps = make_slot(
                "US", 61, state_root=root, provider="psiphon",
                node_id="psiphon-us", provider_label="Psiphon",
                socks_host="127.0.0.1",
            )
            rs = make_slot(
                "US", 62, state_root=root, provider="riseup",
                node_id="riseup-us", provider_label="Riseup",
            )
            self.assertEqual(len({vpn.node_key, ps.node_key, rs.node_key}), 3)
            self.assertEqual(len({vpn.xray_port, ps.xray_port, rs.xray_port}), 3)
            nodes = dict(enhanced.target_nodes([vpn, ps, rs]))
            self.assertEqual(set(nodes), {"direct", "US", "PSIPHON-US", "RISEUP-US"})
            cfg = enhanced.build_server_config(
                [ps], {
                    "direct": {"uuid": UUID, "paths": {
                        "ws": "/ws-d", "grpc": "/grpc-d",
                        "httpupgrade": "/hu-d", "xhttp": "/xh-d",
                    }},
                    "PSIPHON-US": {"uuid": UUID, "paths": {
                        "ws": "/ws-p", "grpc": "/grpc-p",
                        "httpupgrade": "/hu-p", "xhttp": "/xh-p",
                    }},
                },
                root / "cert.pem", root / "key.pem",
                {"dest": "www.microsoft.com:443", "sni": "www.microsoft.com",
                 "private_key": "x", "short_id": "0123456789abcdef"},
                ["ws-tls"],
            )
            outbounds = {o["tag"]: o for o in cfg["outbounds"]}
            self.assertEqual(
                outbounds["slot-psiphon-us-socks"]["settings"]["servers"][0],
                {"address": "127.0.0.1", "port": ps.socks_port},
            )
            rules = [r for r in cfg["routing"]["rules"] if r.get("inboundTag")]
            self.assertTrue(any(
                "enh-psiphon-us-ws-tls" in r["inboundTag"]
                and r.get("outboundTag") == "slot-psiphon-us-socks"
                for r in rules
            ))

    def test_high_index_enhanced_ports_never_collide_with_proxy_or_each_other(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            slots = [
                make_slot("US", 10, state_root=root, provider="psiphon",
                          node_id="psiphon-ca", provider_label="Psiphon",
                          socks_host="127.0.0.1"),
                make_slot("FR", 18, state_root=root, provider="riseup",
                          node_id="riseup-fr", provider_label="Riseup"),
                make_slot("JP", 1, state_root=root),
            ]
            ports = enhanced.port_map(slots, list(enhanced.VARIANTS))
            flat = [p for node in ports.values() for p in node.values()]
            self.assertEqual(len(flat), len(set(flat)))
            self.assertFalse(set(flat) & enhanced.PROXY_RESERVED_PORTS)
            # Existing low-index slot ports remain unchanged.
            self.assertEqual(ports["JP"]["ws-tls"], 11410)
            self.assertGreaterEqual(ports["PSIPHON-CA"]["ws-tls"], 16000)
            self.assertGreaterEqual(ports["RISEUP-FR"]["ws-tls"], 16000)

    def test_gateway_link_includes_provider_egress_and_unique_tags(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ws = Path(tmp) / "ws"
            ws.mkdir()
            slot = make_slot(
                "FR", 63, state_root=root, workspace=ws,
                provider="riseup", node_id="riseup-fr",
                provider_label="Riseup",
            )
            slot.ensure()
            gateway.ensure_credentials(slot)
            slot.hostname_file.write_text("abc123.srv.us\n")
            link = gateway.make_link(slot)
            self.assertIn("#srvus%20-%20France%20-%20Riseup%20-%20VLESS-WS-TLS", link)
            cfg = gateway.xray_config([slot])
            self.assertEqual(cfg["inbounds"][0]["tag"], "slot-riseup-fr-in")
            self.assertEqual(
                cfg["outbounds"][0]["settings"]["servers"][0]["address"],
                slot.ns_ip,
            )

    def test_provider_discovery_combines_both_and_isolates_failures(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_p = [mock.MagicMock(node_key="PSIPHON-US")]
            fake_r = [mock.MagicMock(node_key="RISEUP-FR")]
            with mock.patch("vpnslots.providers.psiphon.discover_psiphon_slots", return_value=fake_p), \
                 mock.patch("vpnslots.providers.riseup.discover_riseup_slots", return_value=fake_r):
                result = providers.discover_provider_slots(root)
            self.assertEqual([s.node_key for s in result], ["PSIPHON-US", "RISEUP-FR"])
            with mock.patch("vpnslots.providers.psiphon.discover_psiphon_slots", side_effect=RuntimeError("x")), \
                 mock.patch("vpnslots.providers.riseup.discover_riseup_slots", return_value=fake_r):
                result = providers.discover_provider_slots(root, log=lambda *_: None)
            self.assertEqual([s.node_key for s in result], ["RISEUP-FR"])


if __name__ == "__main__":
    unittest.main()
