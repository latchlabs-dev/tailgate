#!/usr/bin/env python3
"""Supervise the installed inventory lease independently of the admin writer."""
import json
import os
import signal
import socket
import stat
import subprocess
import sys
import threading
import time
from pathlib import Path

LEDGER = Path("/var/lib/tailgate-admin/approvals.json")
HEARTBEAT = Path("/run/tailgate-inventory-guard/heartbeat")
ARMED = Path("/var/lib/tailgate-inventory-guard/armed")
ADMIN = "tailgate-admin.service"
VERIFY = "tailgate-inventory-verify.service"
WITHDRAW = "tailgate-inventory-withdraw.service"
POLL_INTERVAL = 5.0
HEARTBEAT_INTERVAL = 15.0
PENDING_GRACE = 45.0
SYSTEMCTL_TIMEOUT = 30.0
MAX_CONSECUTIVE_FAILURES = 3


class FatalGuardError(RuntimeError):
    """Non-transient configuration or security error that must fail immediately."""


class GuardState:
    def __init__(self):
        self.last_heartbeat = None
        self.ledger_meta = None
        self.state = None
        self.modified = None

    def invalidate(self):
        self.ledger_meta = None
        self.state = None
        self.modified = None

    def reset(self):
        self.last_heartbeat = None
        self.invalidate()


def _ledger_meta(info):
    if not stat.S_ISREG(info.st_mode) or info.st_size > (2 << 20) + 1:
        raise ValueError("Invalid lease state file")
    return (info.st_dev, info.st_ino, info.st_mtime_ns, info.st_size)


def read_state(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        meta = _ledger_meta(info)
        data = stream.read((2 << 20) + 2)
        if len(data) > (2 << 20) + 1:
            raise ValueError("Oversized lease state")
        return json.loads(data), info.st_mtime, meta


def stat_ledger(path):
    return _ledger_meta(os.lstat(path))


def _is_number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def withdrawal_due(state, modified, now):
    # Give an in-flight policy transaction time to finish. A crash after
    # staging an empty grant list still requires a verified withdrawal.
    if state.get("pending") or state.get("blocked") and not state.get("denial_verified"):
        return now - modified >= PENDING_GRACE
    return bool(state.get("inventory_grants")) and now >= state.get("inventory_expires", 0)


def next_sleep(state, modified, now, max_interval=POLL_INTERVAL):
    if not isinstance(state, dict):
        return max_interval
    deadline = None
    if state.get("pending") or state.get("blocked") and not state.get("denial_verified"):
        if _is_number(modified):
            deadline = modified + PENDING_GRACE
    elif state.get("inventory_grants"):
        expires = state.get("inventory_expires", 0)
        if _is_number(expires):
            deadline = expires
    if deadline is None:
        return max_interval
    return max(0.0, min(max_interval, deadline - now))


def systemctl(*args):
    return subprocess.check_output(
        ["/usr/bin/systemctl", *args], text=True, timeout=SYSTEMCTL_TIMEOUT
    ).strip()


def _sd_notify(message):
    addr = os.environ.get("NOTIFY_SOCKET")
    if not addr:
        return
    if addr.startswith("@"):
        addr = "\0" + addr[1:]
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
            sock.sendto(message.encode("utf-8"), addr)
    except OSError:
        pass


def _verify_units_loaded():
    for unit in (WITHDRAW, VERIFY):
        if systemctl("show", "-p", "LoadState", "--value", unit) != "loaded":
            HEARTBEAT.unlink(missing_ok=True)
            raise FatalGuardError("Missing inventory enforcement service")


def check(cache=None, now=None, monotonic=None):
    ledger = LEDGER
    if now is None:
        now = time.time()
    if monotonic is None:
        monotonic = time.monotonic()

    heartbeat_due = (
        cache is None
        or cache.last_heartbeat is None
        or (monotonic - cache.last_heartbeat) >= HEARTBEAT_INTERVAL
        or not HEARTBEAT.exists()
    )
    units_checked = False
    if heartbeat_due:
        _verify_units_loaded()
        units_checked = True

    verify_due = False
    due = False
    try:
        for attempt in range(2):
            meta = stat_ledger(ledger)
            meta_changed = cache is None or cache.ledger_meta != meta or cache.state is None
            if meta_changed:
                state, modified, meta = read_state(ledger)
                if not isinstance(state, dict) or state.get("version") != 1 or "receipts" not in state:
                    raise ValueError("Invalid inventory ledger")
                if cache is not None:
                    cache.ledger_meta = meta
                    cache.state = state
                    cache.modified = modified
            else:
                state = cache.state
                modified = cache.modified

            due = withdrawal_due(state, modified, now)
            idle = (
                not due
                and not state.get("inventory_grants")
                and not state.get("pending")
                and not (state.get("blocked") and not state.get("denial_verified"))
            )
            verify_due = idle and (heartbeat_due or not ARMED.exists() or meta_changed)
            if not verify_due:
                break
            if not units_checked:
                _verify_units_loaded()
                units_checked = True
            try:
                systemctl("start", VERIFY)
                break
            except subprocess.CalledProcessError:
                # The writer may have committed a new policy during verification.
                # A stable mismatch requires verified withdrawal under its lock;
                # a changed ledger must be re-validated and re-verified before arming or heartbeating.
                latest, _, _ = read_state(ledger)
                if latest == state:
                    due = True
                    if not ARMED.exists():
                        HEARTBEAT.unlink(missing_ok=True)
                        raise RuntimeError("Verify the controller and ledger before arming the guard")
                    break
                if cache is not None:
                    cache.invalidate()
                if attempt == 0:
                    continue
                HEARTBEAT.unlink(missing_ok=True)
                raise RuntimeError("Inventory ledger changed during repeated verification failures")
    except (ValueError, OSError, TypeError):
        if cache is not None:
            cache.invalidate()
        if not ARMED.exists():
            HEARTBEAT.unlink(missing_ok=True)
            raise
        due = True
    if not ARMED.exists():
        with ARMED.open("x") as marker:
            marker.write(str(ledger))
            marker.flush()
            os.fsync(marker.fileno())
        fd = os.open(ARMED.parent, os.O_DIRECTORY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    elif ARMED.read_text() != str(ledger):
        HEARTBEAT.unlink(missing_ok=True)
        raise FatalGuardError("Pinned ledger changed; complete the previous withdrawal first")
    if due:
        if not units_checked:
            _verify_units_loaded()
            units_checked = True
        HEARTBEAT.unlink(missing_ok=True)
        # Fence the regular policy writer before taking the same ledger lock.
        # Preserve an intentionally stopped console, and retry enforcement on
        # restart if the controller is temporarily unavailable.
        active = systemctl("show", "-p", "ActiveState", "--value", ADMIN) in ("active", "activating", "reloading")
        if active:
            systemctl("stop", ADMIN)
        try:
            systemctl("start", WITHDRAW)
        finally:
            if active:
                systemctl("start", ADMIN)
        if cache is not None:
            cache.invalidate()
    if heartbeat_due or verify_due or due:
        staged = HEARTBEAT.with_suffix(".new")
        staged.write_text(str(ledger))
        os.chmod(staged, 0o644)
        os.replace(staged, HEARTBEAT)
        if cache is not None:
            cache.last_heartbeat = monotonic


def run(stop_event=None, sleep=None):
    cache = GuardState()
    consecutive_failures = 0
    notified_ready = False
    if stop_event is None:
        stop_event = threading.Event()

        def _stop(_signum, _frame):
            stop_event.set()

        signal.signal(signal.SIGTERM, _stop)
        signal.signal(signal.SIGINT, _stop)
    try:
        while not stop_event.is_set():
            try:
                check(cache=cache)
                consecutive_failures = 0
                if not notified_ready:
                    _sd_notify("READY=1\nWATCHDOG=1")
                    notified_ready = True
                else:
                    _sd_notify("WATCHDOG=1")
            except FatalGuardError as exc:
                HEARTBEAT.unlink(missing_ok=True)
                cache.reset()
                print(f"inventory-guard: fatal error: {exc}", file=sys.stderr, flush=True)
                raise
            except (
                subprocess.CalledProcessError,
                subprocess.TimeoutExpired,
                RuntimeError,
                OSError,
                ValueError,
                TypeError,
            ) as exc:
                HEARTBEAT.unlink(missing_ok=True)
                cache.reset()
                consecutive_failures += 1
                print(
                    f"inventory-guard: check failed ({consecutive_failures}/{MAX_CONSECUTIVE_FAILURES}): {exc}",
                    file=sys.stderr,
                    flush=True,
                )
                if consecutive_failures >= MAX_CONSECUTIVE_FAILURES:
                    raise
            delay = next_sleep(cache.state, cache.modified, time.time())
            if sleep is not None:
                sleep(delay)
            elif stop_event.wait(delay):
                break
    finally:
        HEARTBEAT.unlink(missing_ok=True)


def main(argv=None):
    args = sys.argv[1:] if argv is None else list(argv)
    if args == ["--daemon"]:
        run()
        return
    if args in ([], ["--once"]):
        check()
        return
    raise SystemExit("usage: inventory-guard.py [--daemon|--once]")


if __name__ == "__main__":
    main()
