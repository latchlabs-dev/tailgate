#!/usr/bin/env python3
"""Supervise the installed inventory lease independently of the admin writer."""
import json
import os
import stat
import subprocess
import time
from pathlib import Path

LEDGER = Path("/var/lib/tailgate-admin/approvals.json")
HEARTBEAT = Path("/run/tailgate-inventory-guard/heartbeat")
ARMED = Path("/var/lib/tailgate-inventory-guard/armed")
ADMIN = "tailgate-admin.service"
VERIFY = "tailgate-inventory-verify.service"
WITHDRAW = "tailgate-inventory-withdraw.service"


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


def withdrawal_due(state, modified, now):
    # Give an in-flight policy transaction time to finish. A crash after
    # staging an empty grant list still requires a verified withdrawal.
    if state.get("pending") or state.get("blocked") and not state.get("denial_verified"):
        return now - modified >= 45
    return bool(state.get("inventory_grants")) and now >= state.get("inventory_expires", 0)


def systemctl(*args):
    return subprocess.check_output(["/usr/bin/systemctl", *args], text=True).strip()


def check():
    ledger = LEDGER
    for unit in (WITHDRAW, VERIFY):
        if systemctl("show", "-p", "LoadState", "--value", unit) != "loaded":
            raise RuntimeError("Missing inventory enforcement service")
    try:
        state, modified = read_state(ledger)
        if not isinstance(state, dict) or state.get("version") != 1 or "receipts" not in state:
            raise ValueError("Invalid inventory ledger")
        due = withdrawal_due(state, modified, time.time())
        if not due and not state.get("inventory_grants") and not state.get("pending"):
            try:
                systemctl("start", VERIFY)
            except subprocess.CalledProcessError:
                # The writer may have committed a new policy during verification.
                # A stable mismatch requires verified withdrawal under its lock.
                latest, _ = read_state(ledger)
                due = latest == state
                if due and not ARMED.exists():
                    raise RuntimeError("Verify the controller and ledger before arming the guard")
    except (ValueError, OSError, TypeError):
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
        # subsequent timer ticks if the controller is temporarily unavailable.
        active = systemctl("show", "-p", "ActiveState", "--value", ADMIN) in ("active", "activating", "reloading")
        if active:
            systemctl("stop", ADMIN)
        try:
            systemctl("start", WITHDRAW)
        finally:
            if active:
                systemctl("start", ADMIN)
    staged = HEARTBEAT.with_suffix(".new")
    staged.write_text(str(ledger))
    os.chmod(staged, 0o644)
    os.replace(staged, HEARTBEAT)


if __name__ == "__main__":
    check()
