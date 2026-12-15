import importlib.util
import json
import os
import subprocess
import tempfile
import threading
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

    def test_idle_stat_caching_skips_reads_and_systemctl_until_verify_interval(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger, heartbeat, armed = [Path(tmp) / n for n in ("ledger", "heartbeat", "armed")]
            ledger.write_text(json.dumps({"version": 1, "receipts": {}}))
            calls = []

            def control(*args):
                calls.append(args)
                if "LoadState" in args:
                    return "loaded"
                return ""

            cache = guard.GuardState()
            with (
                patch.multiple(guard, LEDGER=ledger, HEARTBEAT=heartbeat, ARMED=armed, systemctl=control),
                patch.object(guard, "read_state", wraps=guard.read_state) as read_spy,
            ):
                # Startup tick: LoadState x2, read_state x1, VERIFY x1, arm, heartbeat
                guard.check(cache=cache, now=1000.0, monotonic=100.0)
                self.assertTrue(armed.exists())
                self.assertEqual(heartbeat.read_text(), str(ledger))
                self.assertEqual(read_spy.call_count, 1)
                self.assertEqual(
                    calls,
                    [
                        ("show", "-p", "LoadState", "--value", guard.WITHDRAW),
                        ("show", "-p", "LoadState", "--value", guard.VERIFY),
                        ("start", guard.VERIFY),
                    ],
                )

                # Idle ticks before 5-minute interval: 0 systemctl spawns, 0 ledger reads
                calls.clear()
                read_spy.reset_mock()
                for offset in range(15, 300, 15):
                    guard.check(cache=cache, now=1000.0 + offset, monotonic=100.0 + offset)
                self.assertEqual(calls, [])
                self.assertEqual(read_spy.call_count, 0)
                self.assertEqual(heartbeat.read_text(), str(ledger))

                # At 5-minute interval: re-check LoadState, re-read ledger, run VERIFY
                guard.check(cache=cache, now=1300.0, monotonic=400.0)
                self.assertEqual(read_spy.call_count, 1)
                self.assertEqual(
                    calls,
                    [
                        ("show", "-p", "LoadState", "--value", guard.WITHDRAW),
                        ("show", "-p", "LoadState", "--value", guard.VERIFY),
                        ("start", guard.VERIFY),
                    ],
                )

    def test_idle_ledger_change_triggers_read_and_verify(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger, heartbeat, armed = [Path(tmp) / n for n in ("ledger", "heartbeat", "armed")]
            ledger.write_text(json.dumps({"version": 1, "receipts": {}}))
            calls = []

            def control(*args):
                calls.append(args)
                if "LoadState" in args:
                    return "loaded"
                return ""

            cache = guard.GuardState()
            with (
                patch.multiple(guard, LEDGER=ledger, HEARTBEAT=heartbeat, ARMED=armed, systemctl=control),
                patch.object(guard, "read_state", wraps=guard.read_state) as read_spy,
            ):
                guard.check(cache=cache, now=1000.0, monotonic=100.0)
                calls.clear()
                read_spy.reset_mock()

                # Atomically replace ledger with updated receipts
                staged = ledger.with_suffix(".new")
                staged.write_text(json.dumps({"version": 1, "receipts": {"node-1": {}}}))
                os.replace(staged, ledger)

                guard.check(cache=cache, now=1015.0, monotonic=115.0)
                self.assertEqual(read_spy.call_count, 1)
                self.assertEqual(calls, [("start", guard.VERIFY)])

    def test_fail_closed_on_deleted_corrupted_or_symlinked_ledger_after_arming(self):
        for mode in ("deleted", "corrupted", "symlinked"):
            with self.subTest(mode=mode), tempfile.TemporaryDirectory() as tmp:
                ledger, heartbeat, armed = [Path(tmp) / n for n in ("ledger", "heartbeat", "armed")]
                ledger.write_text(json.dumps({"version": 1, "receipts": {}}))
                calls = []

                def control(*args):
                    calls.append(args)
                    if "LoadState" in args:
                        return "loaded"
                    if "ActiveState" in args:
                        return "inactive"
                    return ""

                cache = guard.GuardState()
                with patch.multiple(guard, LEDGER=ledger, HEARTBEAT=heartbeat, ARMED=armed, systemctl=control):
                    guard.check(cache=cache, now=1000.0, monotonic=100.0)
                    calls.clear()

                    if mode == "deleted":
                        ledger.unlink()
                    elif mode == "corrupted":
                        ledger.write_text("{broken json")
                    elif mode == "symlinked":
                        target = Path(tmp) / "real-ledger"
                        target.write_text(json.dumps({"version": 1, "receipts": {}}))
                        ledger.unlink()
                        ledger.symlink_to(target)

                    guard.check(cache=cache, now=1015.0, monotonic=115.0)
                    self.assertIn(("start", guard.WITHDRAW), calls)

    def test_heartbeat_not_updated_when_withdraw_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger, heartbeat, armed = [Path(tmp) / n for n in ("ledger", "heartbeat", "armed")]
            ledger.write_text(
                json.dumps({"version": 1, "receipts": {}, "inventory_grants": [{}], "inventory_expires": 100})
            )
            armed.write_text(str(ledger))
            heartbeat.write_text(str(ledger))
            calls = []

            def control(*args):
                calls.append(args)
                if "LoadState" in args:
                    return "loaded"
                if "ActiveState" in args:
                    return "active"
                if args == ("start", guard.WITHDRAW):
                    raise subprocess.CalledProcessError(1, ["systemctl", *args])
                return ""

            with patch.multiple(guard, LEDGER=ledger, HEARTBEAT=heartbeat, ARMED=armed, systemctl=control):
                with self.assertRaises(subprocess.CalledProcessError):
                    guard.check(now=200.0, monotonic=100.0)
                self.assertFalse(heartbeat.exists())
                self.assertIn(("stop", guard.ADMIN), calls)
                self.assertIn(("start", guard.ADMIN), calls)

    def test_next_sleep_early_deadline_wakeups(self):
        self.assertEqual(guard.next_sleep({"version": 1, "receipts": {}}, 100.0, 200.0), 15.0)
        self.assertEqual(
            guard.next_sleep({"inventory_grants": [{}], "inventory_expires": 260.0}, 100.0, 200.0),
            15.0,
        )
        self.assertEqual(
            guard.next_sleep({"inventory_grants": [{}], "inventory_expires": 203.5}, 100.0, 200.0),
            3.5,
        )
        self.assertEqual(
            guard.next_sleep({"inventory_grants": [{}], "inventory_expires": 199.0}, 100.0, 200.0),
            0.0,
        )
        self.assertEqual(
            guard.next_sleep({"pending": "approval"}, 159.0, 200.0),
            4.0,
        )
        self.assertEqual(
            guard.next_sleep({"blocked": True, "denial_verified": False}, 157.0, 200.0),
            2.0,
        )
        self.assertEqual(
            guard.next_sleep({"blocked": True, "denial_verified": True}, 157.0, 200.0),
            15.0,
        )

    def test_daemon_run_wakes_early_and_fences_at_inventory_expires(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger, heartbeat, armed = [Path(tmp) / n for n in ("ledger", "heartbeat", "armed")]
            clock = [1000.0]
            mono = [100.0]
            expires = 1004.0
            ledger.write_text(
                json.dumps({"version": 1, "receipts": {}, "inventory_grants": [{}], "inventory_expires": expires})
            )
            calls = []
            sleeps = []
            stop_event = threading.Event()

            def control(*args):
                calls.append(args)
                if "LoadState" in args:
                    return "loaded"
                if "ActiveState" in args:
                    return "active"
                if args == ("start", guard.WITHDRAW):
                    ledger.write_text(json.dumps({"version": 1, "receipts": {}}))
                return ""

            def fake_sleep(delay):
                sleeps.append(delay)
                clock[0] += delay
                mono[0] += delay
                if len(sleeps) >= 2:
                    stop_event.set()

            with (
                patch.multiple(guard, LEDGER=ledger, HEARTBEAT=heartbeat, ARMED=armed, systemctl=control),
                patch.object(guard.time, "time", side_effect=lambda: clock[0]),
                patch.object(guard.time, "monotonic", side_effect=lambda: mono[0]),
            ):
                guard.run(stop_event=stop_event, sleep=fake_sleep)

            self.assertEqual(sleeps[0], 4.0)
            self.assertEqual(sleeps[1], 15.0)
            self.assertIn(("stop", guard.ADMIN), calls)
            self.assertIn(("start", guard.WITHDRAW), calls)
            self.assertIn(("start", guard.ADMIN), calls)
            self.assertLess(calls.index(("stop", guard.ADMIN)), calls.index(("start", guard.WITHDRAW)))

    def test_systemd_unit_configuration(self):
        guard_dir = path.parent
        service = (guard_dir / "tailgate-inventory-guard.service").read_text()
        self.assertIn("Type=simple", service)
        self.assertNotIn("Type=oneshot", service)
        self.assertIn("Restart=always", service)
        self.assertIn("WantedBy=multi-user.target", service)
        self.assertIn("RestrictAddressFamilies=AF_UNIX", service)
        self.assertIn("CapabilityBoundingSet=CAP_DAC_READ_SEARCH", service)
        self.assertIn("ProtectSystem=strict", service)
        self.assertIn("NoNewPrivileges=true", service)
        self.assertFalse((guard_dir / "tailgate-inventory-guard.timer").exists())

