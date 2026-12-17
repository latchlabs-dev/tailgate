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

    def test_idle_stat_caching_skips_reads_and_systemctl_until_heartbeat_interval(self):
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
                first_hb_stat = heartbeat.stat()

                # Intermediate 5s ticks before 15s heartbeat interval:
                # 0 systemctl spawns, 0 ledger reads, heartbeat NOT refreshed
                calls.clear()
                read_spy.reset_mock()
                for offset in (5.0, 10.0):
                    guard.check(cache=cache, now=1000.0 + offset, monotonic=100.0 + offset)
                self.assertEqual(calls, [])
                self.assertEqual(read_spy.call_count, 0)
                self.assertEqual(heartbeat.stat().st_ino, first_hb_stat.st_ino)
                self.assertEqual(heartbeat.stat().st_mtime_ns, first_hb_stat.st_mtime_ns)

                # At 15s heartbeat interval: re-check LoadState and run VERIFY before refreshing heartbeat
                guard.check(cache=cache, now=1015.0, monotonic=115.0)
                self.assertEqual(read_spy.call_count, 0)
                self.assertEqual(
                    calls,
                    [
                        ("show", "-p", "LoadState", "--value", guard.WITHDRAW),
                        ("show", "-p", "LoadState", "--value", guard.VERIFY),
                        ("start", guard.VERIFY),
                    ],
                )
                self.assertEqual(cache.last_heartbeat, 115.0)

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

                guard.check(cache=cache, now=1005.0, monotonic=105.0)
                self.assertEqual(read_spy.call_count, 1)
                self.assertEqual(
                    calls,
                    [
                        ("show", "-p", "LoadState", "--value", guard.WITHDRAW),
                        ("show", "-p", "LoadState", "--value", guard.VERIFY),
                        ("start", guard.VERIFY),
                    ],
                )

    def test_unloaded_unit_unlinks_heartbeat_and_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger, heartbeat, armed = [Path(tmp) / n for n in ("ledger", "heartbeat", "armed")]
            ledger.write_text(json.dumps({"version": 1, "receipts": {}}))
            masked = [False]

            def control(*args):
                if "LoadState" in args:
                    return "masked" if masked[0] and guard.VERIFY in args else "loaded"
                return ""

            cache = guard.GuardState()
            with patch.multiple(guard, LEDGER=ledger, HEARTBEAT=heartbeat, ARMED=armed, systemctl=control):
                guard.check(cache=cache, now=1000.0, monotonic=100.0)
                self.assertTrue(heartbeat.exists())

                masked[0] = True
                with self.assertRaises(RuntimeError):
                    guard.check(cache=cache, now=1015.0, monotonic=115.0)
                self.assertFalse(heartbeat.exists())

    def test_read_state_records_fstat_meta_without_toctou(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger, heartbeat, armed = [Path(tmp) / n for n in ("ledger", "heartbeat", "armed")]
            ledger.write_text(json.dumps({"version": 1, "receipts": {}}))
            orig_stat = guard.stat_ledger
            replaced = [False]

            def racing_stat(p):
                old_meta = orig_stat(p)
                if not replaced[0]:
                    replaced[0] = True
                    staged = p.with_suffix(".new")
                    staged.write_text(json.dumps({"version": 1, "receipts": {"r1": {}}}))
                    os.replace(staged, p)
                return old_meta

            def control(*args):
                return "loaded" if "LoadState" in args else ""

            cache = guard.GuardState()
            with patch.multiple(
                guard,
                LEDGER=ledger,
                HEARTBEAT=heartbeat,
                ARMED=armed,
                systemctl=control,
                stat_ledger=racing_stat,
            ):
                guard.check(cache=cache, now=1000.0, monotonic=100.0)
                self.assertEqual(cache.ledger_meta, orig_stat(ledger))
                self.assertEqual(cache.state, {"version": 1, "receipts": {"r1": {}}})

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

                    guard.check(cache=cache, now=1005.0, monotonic=105.0)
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
        self.assertEqual(guard.next_sleep({"version": 1, "receipts": {}}, 100.0, 200.0), 5.0)
        self.assertEqual(
            guard.next_sleep({"inventory_grants": [{}], "inventory_expires": 260.0}, 100.0, 200.0),
            5.0,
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
            guard.next_sleep({"inventory_grants": [{}], "inventory_expires": True}, 100.0, 200.0),
            5.0,
        )
        self.assertEqual(
            guard.next_sleep({"pending": "approval"}, True, 200.0),
            5.0,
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
            5.0,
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
            self.assertEqual(sleeps[1], 5.0)
            self.assertIn(("stop", guard.ADMIN), calls)
            self.assertIn(("start", guard.WITHDRAW), calls)
            self.assertIn(("start", guard.ADMIN), calls)
            self.assertLess(calls.index(("stop", guard.ADMIN)), calls.index(("start", guard.WITHDRAW)))

    def test_daemon_run_handles_transient_errors_and_retries(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger, heartbeat, armed = [Path(tmp) / n for n in ("ledger", "heartbeat", "armed")]
            ledger.write_text(json.dumps({"version": 1, "receipts": {}}))
            clock = [1000.0]
            mono = [100.0]
            attempts = [0]
            sleeps = []
            stop_event = threading.Event()

            def control(*args):
                if "LoadState" in args:
                    return "loaded"
                if args == ("start", guard.VERIFY):
                    attempts[0] += 1
                    if attempts[0] == 1:
                        raise subprocess.CalledProcessError(1, ["systemctl", *args])
                return ""

            def fake_sleep(delay):
                sleeps.append(delay)
                clock[0] += delay
                mono[0] += delay
                if len(sleeps) >= 2:
                    self.assertTrue(heartbeat.exists())
                    self.assertEqual(heartbeat.read_text(), str(ledger))
                    stop_event.set()

            with (
                patch.multiple(guard, LEDGER=ledger, HEARTBEAT=heartbeat, ARMED=armed, systemctl=control),
                patch.object(guard.time, "time", side_effect=lambda: clock[0]),
                patch.object(guard.time, "monotonic", side_effect=lambda: mono[0]),
                patch("sys.stderr"),
            ):
                guard.run(stop_event=stop_event, sleep=fake_sleep)

            self.assertEqual(attempts[0], 2)
            self.assertEqual(sleeps, [5.0, 5.0])
            self.assertTrue(armed.exists())
            # Clean daemon shutdown unlinks the heartbeat so the writer never sees a stale lease guard.
            self.assertFalse(heartbeat.exists())

    def test_systemd_unit_configuration(self):
        guard_dir = path.parent
        service = (guard_dir / "tailgate-inventory-guard.service").read_text()
        self.assertIn("Type=notify", service)
        self.assertIn("WatchdogSec=30s", service)
        self.assertIn("After=network-online.target tailgate.service", service)
        self.assertIn("inventory-guard.py --daemon", service)
        self.assertNotIn("Type=oneshot", service)
        self.assertNotIn("RuntimeDirectoryPreserve=yes", service)
        self.assertIn("Restart=always", service)
        self.assertIn("WantedBy=multi-user.target", service)
        self.assertIn("RestrictAddressFamilies=AF_UNIX", service)
        self.assertIn("CapabilityBoundingSet=CAP_DAC_READ_SEARCH", service)
        self.assertIn("ProtectSystem=strict", service)
        self.assertIn("NoNewPrivileges=true", service)
        self.assertFalse((guard_dir / "tailgate-inventory-guard.timer").exists())

    def test_main_defaults_to_oneshot_and_requires_daemon_flag_for_loop(self):
        with (
            patch.object(guard, "check") as check_mock,
            patch.object(guard, "run") as run_mock,
        ):
            guard.main([])
            check_mock.assert_called_once_with()
            run_mock.assert_not_called()

            check_mock.reset_mock()
            guard.main(["--once"])
            check_mock.assert_called_once_with()
            run_mock.assert_not_called()

            check_mock.reset_mock()
            guard.main(["--daemon"])
            run_mock.assert_called_once_with()
            check_mock.assert_not_called()

            with self.assertRaises(SystemExit):
                guard.main(["--unknown"])

    def test_verify_failure_with_mid_check_ledger_change_revalidates_before_arming(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger, heartbeat, armed = [Path(tmp) / n for n in ("ledger", "heartbeat", "armed")]
            ledger.write_text(json.dumps({"version": 1, "receipts": {}}))
            verify_calls = [0]

            def control(*args):
                if "LoadState" in args:
                    return "loaded"
                if args == ("start", guard.VERIFY):
                    verify_calls[0] += 1
                    if verify_calls[0] == 1:
                        # Writer commits a corrupted ledger mid-verification: must NOT arm or heartbeat!
                        ledger.write_text(json.dumps({"version": 999}))
                        raise subprocess.CalledProcessError(1, ["systemctl", *args])
                return ""

            cache = guard.GuardState()
            with patch.multiple(guard, LEDGER=ledger, HEARTBEAT=heartbeat, ARMED=armed, systemctl=control):
                with self.assertRaises(ValueError):
                    guard.check(cache=cache, now=1000.0, monotonic=100.0)
                self.assertFalse(armed.exists())
                self.assertFalse(heartbeat.exists())

            # Now test a valid mid-check commit: re-check runs VERIFY on the new ledger before arming.
            ledger.write_text(json.dumps({"version": 1, "receipts": {}}))
            verify_calls[0] = 0

            def control_valid_change(*args):
                if "LoadState" in args:
                    return "loaded"
                if args == ("start", guard.VERIFY):
                    verify_calls[0] += 1
                    if verify_calls[0] == 1:
                        staged = ledger.with_suffix(".new")
                        staged.write_text(json.dumps({"version": 1, "receipts": {"n1": {}}}))
                        os.replace(staged, ledger)
                        raise subprocess.CalledProcessError(1, ["systemctl", *args])
                return ""

            cache = guard.GuardState()
            with patch.multiple(guard, LEDGER=ledger, HEARTBEAT=heartbeat, ARMED=armed, systemctl=control_valid_change):
                guard.check(cache=cache, now=1000.0, monotonic=100.0)
                self.assertEqual(verify_calls[0], 2)
                self.assertTrue(armed.exists())
                self.assertEqual(heartbeat.read_text(), str(ledger))

    def test_daemon_run_surfaces_fatal_and_sustained_errors_to_systemd(self):
        # 1. Missing enforcement unit fails immediately on first tick and unlinks heartbeat.
        with tempfile.TemporaryDirectory() as tmp:
            ledger, heartbeat, armed = [Path(tmp) / n for n in ("ledger", "heartbeat", "armed")]
            ledger.write_text(json.dumps({"version": 1, "receipts": {}}))
            heartbeat.write_text(str(ledger))

            def missing_unit(*args):
                return "masked" if "LoadState" in args else ""

            with (
                patch.multiple(guard, LEDGER=ledger, HEARTBEAT=heartbeat, ARMED=armed, systemctl=missing_unit),
                patch("sys.stderr"),
            ):
                with self.assertRaises(guard.FatalGuardError):
                    guard.run(stop_event=threading.Event(), sleep=lambda _d: None)
                self.assertFalse(heartbeat.exists())

        # 2. Pinned ledger mismatch fails immediately and unlinks heartbeat.
        with tempfile.TemporaryDirectory() as tmp:
            ledger, heartbeat, armed = [Path(tmp) / n for n in ("ledger", "heartbeat", "armed")]
            ledger.write_text(json.dumps({"version": 1, "receipts": {}}))
            armed.write_text("/some/other/ledger.json")
            heartbeat.write_text(str(ledger))

            with (
                patch.multiple(guard, LEDGER=ledger, HEARTBEAT=heartbeat, ARMED=armed, systemctl=lambda *a: "loaded" if "LoadState" in a else ""),
                patch("sys.stderr"),
            ):
                with self.assertRaises(guard.FatalGuardError):
                    guard.run(stop_event=threading.Event(), sleep=lambda _d: None)
                self.assertFalse(heartbeat.exists())

        # 3. Sustained transient failures exceed MAX_CONSECUTIVE_FAILURES and exit non-zero.
        with tempfile.TemporaryDirectory() as tmp:
            ledger, heartbeat, armed = [Path(tmp) / n for n in ("ledger", "heartbeat", "armed")]
            ledger.write_text(json.dumps({"version": 1, "receipts": {}}))
            heartbeat.write_text(str(ledger))
            attempts = [0]

            def always_fail(*args):
                if "LoadState" in args:
                    return "loaded"
                if args == ("start", guard.VERIFY):
                    attempts[0] += 1
                    raise subprocess.CalledProcessError(1, ["systemctl", *args])
                return ""

            with (
                patch.multiple(guard, LEDGER=ledger, HEARTBEAT=heartbeat, ARMED=armed, systemctl=always_fail),
                patch("sys.stderr"),
            ):
                with self.assertRaises(RuntimeError):
                    guard.run(stop_event=threading.Event(), sleep=lambda _d: None)
                self.assertEqual(attempts[0], guard.MAX_CONSECUTIVE_FAILURES)
                self.assertFalse(heartbeat.exists())

    def test_blocked_unverified_respects_pending_grace_and_skips_premature_verify(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger, heartbeat, armed = [Path(tmp) / n for n in ("ledger", "heartbeat", "armed")]
            ledger.write_text(json.dumps({"version": 1, "receipts": {}, "blocked": "drift", "denial_verified": False}))
            os.utime(ledger, (1000.0, 1000.0))
            armed.write_text(str(ledger))
            calls = []

            def control(*args):
                calls.append(args)
                if "LoadState" in args:
                    return "loaded"
                return ""

            cache = guard.GuardState()
            with patch.multiple(guard, LEDGER=ledger, HEARTBEAT=heartbeat, ARMED=armed, systemctl=control):
                # Within PENDING_GRACE (10s < 45s): must NOT trigger VERIFY or WITHDRAW.
                guard.check(cache=cache, now=1010.0, monotonic=100.0)
                self.assertNotIn(("start", guard.VERIFY), calls)
                self.assertNotIn(("start", guard.WITHDRAW), calls)

    def test_systemctl_timeout_and_sd_notify_watchdog(self):
        with patch.object(guard.subprocess, "check_output", return_value="loaded\n") as co:
            self.assertEqual(guard.systemctl("show", "x"), "loaded")
            co.assert_called_once_with(
                ["/usr/bin/systemctl", "show", "x"], text=True, timeout=guard.SYSTEMCTL_TIMEOUT
            )

        with tempfile.TemporaryDirectory() as tmp:
            ledger, heartbeat, armed = [Path(tmp) / n for n in ("ledger", "heartbeat", "armed")]
            ledger.write_text(json.dumps({"version": 1, "receipts": {}}))
            notices = []
            stop_event = threading.Event()

            def ok_control(*args):
                return "loaded" if "LoadState" in args else ""

            with (
                patch.multiple(
                    guard,
                    LEDGER=ledger,
                    HEARTBEAT=heartbeat,
                    ARMED=armed,
                    systemctl=ok_control,
                    _sd_notify=lambda msg: notices.append(msg),
                ),
            ):
                guard.run(stop_event=stop_event, sleep=lambda _d: stop_event.set())
            self.assertEqual(notices, ["READY=1\nWATCHDOG=1"])
            self.assertFalse(heartbeat.exists())

            # TimeoutExpired is caught, unlinks heartbeat, and surfaces after MAX_CONSECUTIVE_FAILURES.
            heartbeat.write_text(str(ledger))

            def hang_control(*args):
                raise subprocess.TimeoutExpired(["systemctl", *args], guard.SYSTEMCTL_TIMEOUT)

            with (
                patch.multiple(guard, LEDGER=ledger, HEARTBEAT=heartbeat, ARMED=armed, systemctl=hang_control),
                patch("sys.stderr"),
            ):
                with self.assertRaises(subprocess.TimeoutExpired):
                    guard.run(stop_event=threading.Event(), sleep=lambda _d: None)
            self.assertFalse(heartbeat.exists())


