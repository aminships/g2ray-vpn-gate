import base64
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from vpnslots import catalog, cli, daemon, labels, slots as slot_mod
from vpnslots.catalog import CatalogClient, build_catalog
from vpnslots.config import make_slot

CONFIG = """client
dev tun
proto tcp
remote 198.51.100.10 443
dhcp-option DNS 1.1.1.1
<ca></ca>
"""
B64 = base64.b64encode(CONFIG.encode()).decode()


def row(ip, country, country_long, ping="42", speed="10000000"):
    return (
        f"vpn{ip},{ip},100,{ping},{speed},{country_long},{country},"
        f"0,0,0,0,0,op,msg,{B64}"
    )


RAW = "\n".join([
    row("198.51.100.10", "JP", "Japan"),
    row("198.51.100.11", "US", "United States"),
    row("198.51.100.12", "TH", "Thailand"),
    row("198.51.100.13", "RO", "Romania"),
    row("198.51.100.14", "KR", "Korea Republic of"),
    row("198.51.100.15", "XK", "Kosovo"),
])


class CatalogTests(unittest.TestCase):
    def test_discovers_all_countries_with_canonical_full_names(self):
        data = build_catalog(RAW)
        self.assertEqual(
            sorted(data["countries"]),
            ["JP", "KR", "RO", "TH", "US", "XK"],
        )
        self.assertEqual(data["countries"]["JP"]["name"], "Japan")
        self.assertEqual(data["countries"]["KR"]["name"], "South Korea")
        self.assertEqual(data["countries"]["KR"]["country_long"], "Korea Republic of")
        self.assertEqual(data["countries"]["XK"]["name"], "Kosovo")
        self.assertEqual(data["countries"]["US"]["name"], "United States")

    def test_catalog_ignores_malformed_rows_and_zero_ping(self):
        raw = "\n".join([
            "short,line",
            row("198.51.100.1", "JP", "Japan"),
            row("198.51.100.2", "US", "United States", ping="0"),
            row("198.51.100.3", "ZZZ", "Bad code"),
        ])
        data = build_catalog(raw)
        self.assertEqual(sorted(data["countries"]), ["JP"])

    def test_catalog_client_caches_and_survives_api_outage(self):
        with tempfile.TemporaryDirectory() as tmp:
            calls = {"n": 0}

            def fetcher():
                calls["n"] += 1
                if calls["n"] == 1:
                    return RAW
                raise RuntimeError("api down")

            client = CatalogClient(
                state_root=Path(tmp), ttl=60, fetcher=fetcher,
            )
            first = client.refresh(force=True)
            self.assertIn("JP", first["countries"])
            self.assertEqual(client.codes(), ["JP", "KR", "RO", "TH", "US", "XK"])
            # Fresh cache within TTL does not call API.
            client.refresh()
            self.assertEqual(calls["n"], 1)
            # Forced failure preserves last-known-good catalog.
            second = client.refresh(force=True)
            self.assertIn("TH", second["countries"])
            self.assertTrue(client.is_stale())
            # New client loads persisted cache even when API fails.
            other = CatalogClient(state_root=Path(tmp), ttl=0, fetcher=fetcher)
            self.assertIn("US", other.catalog()["countries"])
            self.assertIn("US", other.refresh(force=True)["countries"])

    def test_discover_slots_allocates_all_catalog_countries(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch(
                "vpnslots.catalog.api.fetch_raw", return_value=RAW,
            ):
                slots = slot_mod.discover_slots(
                    state_root=Path(tmp),
                    workspace=Path(tmp),
                )
            by_code = {s.country: s for s in slots}
            self.assertEqual(
                sorted(by_code),
                ["JP", "KR", "RO", "TH", "US", "XK"],
            )
            self.assertEqual(by_code["JP"].index, 1)
            self.assertEqual(by_code["KR"].index, 3)
            self.assertEqual(by_code["US"].country_name, "United States")
            self.assertEqual(by_code["KR"].country_name, "South Korea")
            self.assertGreaterEqual(by_code["TH"].index, 4)
            self.assertEqual(
                len({s.index for s in slots}), len(slots),
            )


class AllocationTests(unittest.TestCase):
    def test_preserves_legacy_and_reeuses_new_country_identity(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            first = slot_mod.allocate_index(root, "TH")
            second = slot_mod.allocate_index(root, "RO")
            self.assertNotIn(first, (1, 2, 3))
            self.assertNotEqual(first, second)
            self.assertEqual(slot_mod.allocate_index(root, "TH"), first)
            table = slot_mod.load_allocations(root)
            self.assertEqual(table["JP"], 1)
            self.assertEqual(table["AU"], 2)
            self.assertEqual(table["KR"], 3)
            self.assertEqual(table["TH"], first)

    def test_allocates_after_country_removed_from_catalog(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            raw1 = "\n".join([
                row("198.51.100.10", "JP", "Japan"),
                row("198.51.100.12", "TH", "Thailand"),
            ])
            raw2 = row("198.51.100.11", "US", "United States")
            with mock.patch("vpnslots.catalog.api.fetch_raw", return_value=raw1):
                slots1 = slot_mod.discover_slots(state_root=root)
            th_index = next(s.index for s in slots1 if s.country == "TH")
            with mock.patch("vpnslots.catalog.api.fetch_raw", return_value=raw2):
                slots2 = slot_mod.discover_slots(state_root=root, force_refresh=True)
            self.assertEqual([s.country for s in slots2], ["US"])
            us = slots2[0]
            self.assertNotEqual(us.index, th_index)
            # Returning TH keeps its original identity.
            with mock.patch(
                "vpnslots.catalog.api.fetch_raw", return_value=raw1,
            ):
                slots3 = slot_mod.discover_slots(state_root=root, force_refresh=True)
            th = next(s for s in slots3 if s.country == "TH")
            self.assertEqual(th.index, th_index)

    def test_dynamic_slots_removes_missing_country_on_catalog_change(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ws = Path(tmp) / "ws"
            ws.mkdir()
            raw1 = "\n".join([
                row("198.51.100.10", "JP", "Japan"),
                row("198.51.100.12", "TH", "Thailand"),
            ])
            raw2 = row("198.51.100.10", "JP", "Japan")
            responses = [raw1, raw2]
            client = CatalogClient(
                state_root=root, ttl=0,
                fetcher=lambda: responses.pop(0),
            )
            dynamic = daemon.DynamicSlots(
                root, ws, client=client,
                slot_options={"include_providers": False},
            )
            slots1, _ = dynamic.refresh()
            self.assertEqual([s.country for s in slots1], ["JP", "TH"])
            slots2, _ = dynamic.refresh()
            self.assertEqual([s.country for s in slots2], ["JP"])


class LabelTests(unittest.TestCase):
    def test_labels_include_tunnel_full_country_protocol_and_ip(self):
        self.assertEqual(
            labels.make_label("srvus", "US", "ws-tls"),
            "srvus - United States - VLESS-WS-TLS",
        )
        self.assertEqual(
            labels.make_label("cloudflared", "JP", "httpupgrade-tls"),
            "cloudflared - Japan - VLESS-HTTPUpgrade-TLS",
        )
        self.assertEqual(
            labels.make_label("tunnlgg", "KR", "xhttp-tls", ip=True),
            "tunnlgg - South Korea - VLESS-XHTTP-TLS-IP",
        )
        self.assertEqual(
            labels.make_label("srvus", "TH", "grpc-tls", egress="Psiphon"),
            "srvus - Thailand - Psiphon - VLESS-gRPC-TLS",
        )
        self.assertEqual(
            labels.make_label("local", "direct", "reality"),
            "local - Direct - VLESS-REALITY",
        )
        self.assertEqual(
            labels.make_label("srvus", "RO", "legacy-ws"),
            "srvus - Romania - VLESS-WS-TLS",
        )

    def test_cli_known_slots_reads_allocation_without_network(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            slot_mod.allocate_index(root, "TH")
            args = type("Args", (), {
                "state_root": root,
                "netns_prefix": "netns",
                "subnet_base": "10.210.0.0/16",
                "test_mode": False,
                "workspace": Path(tmp),
                "tcp443_policy": None,
                "countries": "auto",
            })()
            known = {s.country: s for s in cli.known_slots(args)}
            self.assertIn("TH", known)
            self.assertEqual(known["TH"].country_name, "Thailand")
            self.assertIn("JP", known)


if __name__ == "__main__":
    unittest.main()
