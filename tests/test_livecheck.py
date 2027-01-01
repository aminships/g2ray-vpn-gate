import tempfile
import unittest
from pathlib import Path
from unittest import mock

from vpnslots import gateway, livecheck
from vpnslots.config import make_slot
from vpnslots.state import write_json
import json
import subprocess


class LivecheckTests(unittest.TestCase):
    def test_check_slot_tolerates_malformed_current_json(self):
        with tempfile.TemporaryDirectory() as tmp:
            slot = make_slot("JP", 1, state_root=Path(tmp))
            slot.ensure()
            gateway.ensure_credentials(slot)
            slot.hostname_file.write_text("abc123.srv.us\n", encoding="utf-8")
            write_json(slot.current_json, ["not", "an", "object"])
            with mock.patch.object(
                livecheck.socket, "getaddrinfo", return_value=[]
            ), mock.patch.object(
                livecheck, "_start_client", return_value=(None, True)
            ):
                row = livecheck.check_slot(slot)
            self.assertEqual(row["expected_relay"], "")
            self.assertEqual(row["error"], "client did not open SOCKS listener")

    def test_check_slot_without_hostname_returns_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            slot = make_slot("JP", 1, state_root=Path(tmp))
            slot.ensure()
            row = livecheck.check_slot(slot)
            self.assertEqual(row["error"], "no hostname")
            self.assertFalse(row["hostname_resolves"])

    def test_check_slot_rotates_broken_credentials_before_resolving(self):
        with tempfile.TemporaryDirectory() as tmp:
            slot = make_slot("JP", 1, state_root=Path(tmp))
            slot.ensure()
            gateway.ensure_credentials(slot)
            slot.key_file.write_text("corrupt\n", encoding="utf-8")
            slot.hostname_file.write_text("stale123.srv.us\n", encoding="utf-8")
            slot.tunnel_log.write_text(
                "banner https://stale123.srv.us\n", encoding="utf-8"
            )
            with mock.patch.object(livecheck.socket, "getaddrinfo") as resolve:
                row = livecheck.check_slot(slot)
            resolve.assert_not_called()
            self.assertEqual(row["error"], "no hostname")
            self.assertFalse(slot.hostname_file.exists())
            self.assertFalse(slot.tunnel_log.exists())
            self.assertTrue(slot.key_file.read_text().startswith(
                "-----BEGIN OPENSSH PRIVATE KEY-----"))

    def test_check_slot_rejects_non_finite_speed_metrics(self):
        for metrics in (
            "0.10 nan 2000000",
            "0.10 inf 2000000",
            "0.10 1.0 nan",
            "0.10 1.0 1e309",
            "nan 1.0 2000000",
        ):
            with self.subTest(metrics=metrics), tempfile.TemporaryDirectory() as tmp:
                slot = make_slot("JP", 1, state_root=Path(tmp))
                slot.ensure()
                gateway.ensure_credentials(slot)
                slot.hostname_file.write_text("abc123.srv.us\n")
                write_json(slot.current_json, {"ip": "198.51.100.10"})
                ipify = subprocess.CompletedProcess([], 0, "198.51.100.10\n", "")
                ipinfo = subprocess.CompletedProcess(
                    [], 0, json.dumps({"ip": "198.51.100.10", "country": "JP"}), ""
                )
                speed = subprocess.CompletedProcess([], 0, metrics, "")
                fake_proc = mock.MagicMock(pid=999999)
                with mock.patch.object(
                    livecheck.socket, "getaddrinfo", return_value=[]
                ), mock.patch.object(
                    livecheck, "_start_client", return_value=(fake_proc, False)
                ), mock.patch.object(
                    livecheck, "_socks_curl",
                    side_effect=[ipify, ipinfo, speed, speed, speed, speed],
                ), mock.patch.object(
                    livecheck, "_dns_query", return_value=False
                ), mock.patch.object(livecheck, "_stop_client"):
                    row = livecheck.check_slot(slot)
                self.assertEqual(row["error"], "malformed speed metrics")
                self.assertEqual(row["e2e_bytes"], 0)
                self.assertEqual(row["e2e_mbps"], 0.0)
                self.assertFalse(row["dns_udp"])

    def test_verify_live_skips_unhealthy_countries_and_checks_healthy(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ws = root / "ws"
            ws.mkdir()
            healthy = make_slot("JP", 1, state_root=root, workspace=ws)
            empty = make_slot("TH", 4, state_root=root, workspace=ws)
            for slot in (healthy, empty):
                slot.ensure()
            write_json(empty.status_json, {
                "country": "TH", "state": "FAIL_CLOSED",
                "reason": "probe produced no results",
            })
            good_row = {
                "country": "JP", "hostname_resolves": True, "socks_exit": "1.2.3.4",
                "exit_country": "JP", "expected_relay": "1.2.3.4",
                "dns_udp": True, "e2e_ttfb_ms": 10, "e2e_mbps": 5.0,
                "e2e_bytes": 2000000, "error": "", "expected_tcp443": False,
            }
            with mock.patch.object(
                livecheck, "check_direct",
                return_value={"ok": True, "hostname_resolves": True,
                              "hostname": "x", "exit_ip": "1", "exit_org": "o",
                              "baseline_ip": "1", "error": ""},
            ), mock.patch.object(
                livecheck, "check_slot", return_value=dict(good_row),
            ), mock.patch.object(
                livecheck.links, "_slot_is_healthy",
                side_effect=lambda slot, _: slot.country == "JP",
            ):
                payload, ok = livecheck.verify_live(
                    [healthy, empty], workspace=ws,
                    out=root / "live.json",
                )
            self.assertTrue(ok)
            by_country = {row["country"]: row for row in payload["slots"]}
            self.assertFalse(by_country["JP"].get("skipped"))
            self.assertTrue(by_country["TH"]["skipped"])
            self.assertIn("probe produced no results", by_country["TH"]["reason"])
            saved = json.loads((root / "live.json").read_text())
            self.assertTrue(saved["ok"])


if __name__ == "__main__":
    unittest.main()
