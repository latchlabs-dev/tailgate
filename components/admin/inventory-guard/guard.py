#!/usr/bin/env python3
"""Supervise the installed inventory lease independently of the admin writer."""
import json
import os
import signal
import stat
import subprocess
import threading
import time
from pathlib import Path

LEDGER = Path("/var/lib/tailgate-admin/approvals.json")
HEARTBEAT = Path("/run/tailgate-inventory-guard/heartbeat")
ARMED = Path("/var/lib/tailgate-inventory-guard/armed")
ADMIN = "tailgate-admin.service"
VERIFY = "tailgate-inventory-verify.service"
WITHDRAW = "tailgate-inventory-withdraw.service"
HEARTBEAT_INTERVAL = 15.0
VERIFY_INTERVAL = 300.0
PENDING_GRACE = 45.0


class GuardState:
    def __init__(self):
        self.last_safety_check = None
        self.last_verify = None
        self.ledger_meta = None
        self.state = None
        self.modified = None

    def invalidate(self):
        self.ledger_meta = None
        self.state = None
        self.modified = None


def read_state(path):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > (2 << 20) + 1:
            raise ValueError("Invalid lease state file")
        data = stream.read((2 << 20) + 2)
        if len(data) > (2 << 20) + 1:
            raise ValueError("Oversized lease state")
        return json.loads(data), info.st_mtime


def stat_ledger(path):
    info = os.lstat(path)
    if not stat.S_ISREG(info.st_mode) or info.st_size > (2 << 20) + 1:
        raise ValueError("Invalid lease state file")
    return (info.st_dev, info.st_ino, info.st_mtime_ns, info.st_size)


def withdrawal_due(state, modified, now):
    # Give an in-flight policy transaction time to finish. A crash after
    # staging an empty grant list still requires a verified withdrawal.
    if state.get("pending") or state.get("blocked") and not state.get("denial_verified"):
        return now - modified >= PENDING_GRACE
    return bool(state.get("inventory_grants")) and now >= state.get("inventory_expires", 0)


def next_sleep(state, modified, now, max_interval=HEARTBEAT_INTERVAL):
    if not isinstance(state, dict):
        return max_interval
    deadline = None
    if state.get("pending") or state.get("blocked") and not state.get("denial_verified"):
        if isinstance(modified, (int, float)):
            deadline = modified + PENDING_GRACE
    elif state.get("inventory_grants"):
        expires = state.get("inventory_expires", 0)
        if isinstance(expires, (int, float)):
            deadline = expires
    if deadline is None:
        return max_interval
    return max(0.0, min(max_interval, deadline - now))


def systemctl(*args):
    return subprocess.check_output(["/usr/bin/systemctl", *args], text=True).strip()


def check(cache=None, now=None, monotonic=None):
    ledger = LEDGER
    if now is None:
        now = time.time()
    if monotonic is None:
        monotonic = time.monotonic()

    periodic_due = (
        cache is None
        or cache.last_safety_check is None
        or (monotonic - cache.last_safety_check) >= VERIFY_INTERVAL
    )
    if periodic_due:
        for unit in (WITHDRAW, VERIFY):
            if systemctl("show", "-p", "LoadState", "--value", unit) != "loaded":
                raise RuntimeError("Missing inventory enforcement service")
        if cache is not None:
            cache.last_safety_check = monotonic

    try:
        meta = stat_ledger(ledger)
        meta_changed = cache is None or cache.ledger_meta != meta or cache.state is None
        if meta_changed or periodic_due:
            state, modified = read_state(ledger)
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
        idle = not due and not state.get("inventory_grants") and not state.get("pending")
        verify_due = (
            cache is None
            or not ARMED.exists()
            or meta_changed
            or cache.last_verify is None
            or (monotonic - cache.last_verify) >= VERIFY_INTERVAL
        )
        if idle and verify_due:
            try:
                systemctl("start", VERIFY)
                if cache is not None:
                    cache.last_verify = monotonic
            except subprocess.CalledProcessError:
                # The writer may have committed a new policy during verification.
                # A stable mismatch requires verified withdrawal under its lock.
                latest, latest_modified = read_state(ledger)
                due = latest == state
                if due and not ARMED.exists():
                    raise RuntimeError("Verify the controller and ledger before arming the guard")
                if not due and cache is not None:
                    cache.ledger_meta = None
                    cache.state = latest
                    cache.modified = latest_modified
    except (ValueError, OSError, TypeError):
        if cache is not None:
            cache.invalidate()
        if not ARMED.exists():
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
        raise RuntimeError("Pinned ledger changed; complete the previous withdrawal first")
    if due:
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
    staged = HEARTBEAT.with_suffix(".new")
    staged.write_text(str(ledger))
    os.chmod(staged, 0o644)
    os.replace(staged, HEARTBEAT)


def run(stop_event=None, sleep=None):
    cache = GuardState()
    if stop_event is None:
        stop_event = threading.Event()

        def _stop(_signum, _frame):
            stop_event.set()

        signal.signal(signal.SIGTERM, _stop)
        signal.signal(signal.SIGINT, _stop)
    while not stop_event.is_set():
        check(cache=cache)
        delay = next_sleep(cache.state, cache.modified, time.time())
        if sleep is not None:
            sleep(delay)
        elif stop_event.wait(delay):
            break


if __name__ == "__main__":
    run()
