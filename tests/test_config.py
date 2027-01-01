import contextlib
import io
import os
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from vpnslots import cli
from vpnslots.config import (
    COUNTRY_INDEX,
    MAX_SLOTS,
    make_slot,
    make_slots,
)


class ConfigTests(unittest.TestCase):
    def test_explicit_slots_preserve_live_indices(self):
        with tempfile.TemporaryDirectory() as tmp:
            slots = make_slots("JP,KR,AU", state_root=Path(tmp))
            self.assertEqual([s.country for s in slots], ["JP", "KR", "AU"])
            by_code = {s.country: s for s in slots}
            self.assertEqual(by_code["JP"].index, 1)
            self.assertEqual(by_code["KR"].index, 3)
            self.assertEqual(by_code["AU"].index, 2)
            self.assertEqual(len({s.netns for s in slots}), 3)
            self.assertEqual(len({s.subnet for s in slots}), 3)
            self.assertEqual(len({s.socks_port for s in slots}), 3)
            self.assertEqual(
                by_code["JP"].workspace,
                Path(__file__).resolve().parents[1],
            )

    def test_indices_preserve_live_paths(self):
        self.assertEqual(COUNTRY_INDEX, {"JP": 1, "AU": 2, "KR": 3})
        with tempfile.TemporaryDirectory() as tmp:
            slots = {
                s.country: s
                for s in make_slots("JP,KR,AU", state_root=Path(tmp))
            }
            self.assertEqual(slots["JP"].xray_port, 10101)
            self.assertEqual(slots["KR"].xray_port, 10103)
            self.assertEqual(slots["AU"].xray_port, 10102)

    def test_state_paths(self):
        with tempfile.TemporaryDirectory() as tmp:
            slot = make_slot("JP", COUNTRY_INDEX["JP"], state_root=Path(tmp))
            slot.ensure()
            self.assertEqual(slot.current_json, Path(tmp) / "jp" / "current.json")
            self.assertEqual(slot.banned_json.parent, Path(tmp) / "jp")
            self.assertEqual(slot.lock_file.name, "slot.lock")
            self.assertEqual(os.stat(slot.state_dir).st_mode & 0o777, 0o700)
            self.assertEqual(slot.country_name, "Japan")

    def test_test_mode_offsets_ports(self):
        prod = make_slot("AU", COUNTRY_INDEX["AU"])
        test = make_slot("AU", COUNTRY_INDEX["AU"], test_mode=True)
        self.assertEqual(test.xray_port, prod.xray_port + 1000)
        self.assertEqual(test.socks_port, prod.socks_port + 1000)

    def test_rejects_invalid_country_code_and_index(self):
        with self.assertRaises(ValueError):
            make_slot("DE", 0)
        with self.assertRaises(ValueError):
            make_slot("US", 0)
        with self.assertRaises(ValueError):
            make_slot("USA", 1)
        with self.assertRaises(ValueError):
            make_slot("JP", MAX_SLOTS + 1)
        with self.assertRaises(ValueError):
            make_slots("JP,USA")

    def test_dynamic_slots_are_not_capped_at_three(self):
        with tempfile.TemporaryDirectory() as tmp:
            slots = make_slots(
                "JP,KR,AU,US,TH,RO",
                state_root=Path(tmp),
            )
            self.assertEqual(len(slots), 6)
            self.assertEqual(len({s.index for s in slots}), 6)
            self.assertEqual(len({s.xray_port for s in slots}), 6)
            self.assertGreaterEqual(MAX_SLOTS, 200)

    def test_rejects_duplicate_country_lists(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                make_slots("JP,JP", state_root=Path(tmp))
            with self.assertRaises(ValueError):
                make_slots(("JP", "JP"), state_root=Path(tmp))

    def test_auto_countries_uses_dynamic_discovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            with mock.patch(
                "vpnslots.slots.discover_slots", return_value=[],
            ) as discover:
                make_slots("auto", state_root=Path(tmp))
                make_slots(None, state_root=Path(tmp))
                make_slots("", state_root=Path(tmp))
        self.assertEqual(discover.call_count, 3)

    def test_cli_rejects_invalid_countries_without_traceback(self):
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            rc = cli.main(["--countries", "JP,USA", "status"])
        self.assertEqual(rc, 2)
        self.assertIn("unsupported country", err.getvalue())
        self.assertNotIn("Traceback", err.getvalue())

    def test_tuple_and_whitespace_country_lists(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(
                [
                    s.country
                    for s in make_slots(("JP", "KR", "AU"), state_root=Path(tmp))
                ],
                ["JP", "KR", "AU"],
            )
            self.assertEqual(
                [
                    s.country
                    for s in make_slots(" jp , kr ", state_root=Path(tmp))
                ],
                ["JP", "KR"],
            )


if __name__ == "__main__":
    unittest.main()
