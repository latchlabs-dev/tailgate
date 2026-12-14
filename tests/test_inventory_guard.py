import importlib.util
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

path = Path(__file__).resolve().parents[1] / "components/admin/inventory-guard/guard.py"
spec = importlib.util.spec_from_file_location("inventory_guard", path)
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)


class InventoryGuardTest(unittest.TestCase):
    def test_expiry_fences_active_writer_and_withdraws_with_console_offline(self):
        for status in ("active", "inactive"):
            with self.subTest(status=status), tempfile.TemporaryDirectory() as tmp:
                ledger, heartbeat, armed = [Path(tmp)/n for n in ("ledger", "heartbeat", "armed")]
                ledger.write_text(json.dumps({"version": 1,"receipts": {}, "inventory_grants": [{}], "inventory_expires": 1}))
                calls = []
                def control(*args):
                    calls.append(args)
                    if "LoadState" in args:
                        return "loaded"
                    if "ActiveState" in args:
                        return status
                    return ""
                with patch.multiple(guard, LEDGER=ledger, HEARTBEAT=heartbeat, ARMED=armed, systemctl=control):
                    guard.check()
                    self.assertEqual(heartbeat.read_text(), str(ledger))
                    self.assertIn(("start", guard.WITHDRAW), calls)
                    self.assertEqual(("start", guard.ADMIN) in calls, status == "active")
                    if status == "active":
                        self.assertLess(calls.index(("stop",guard.ADMIN)),calls.index(("start",guard.WITHDRAW)))
                    calls.clear()
                    ledger.write_text("malformed")
                    guard.check()
                    self.assertIn(("start", guard.WITHDRAW), calls)

    def test_interrupted_transition_requires_verification(self):
        state = {"pending": "approval"}
        self.assertTrue(guard.withdrawal_due(state, 5, 55))
        self.assertFalse(guard.withdrawal_due(state, 45, 55))
