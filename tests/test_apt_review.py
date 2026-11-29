"""Synthetic attribution regression for the local APT observer. Runs without root."""

import json
import os
from pathlib import Path
import runpy
import sqlite3
import unittest

OBSERVER = runpy.run_path(
    str(Path(__file__).resolve().parents[1] / "packaging/apt/apt-review")
)
BOOT = "00000000-0000-4000-8000-000000000001"
TARGET = "/etc/cron.d/example"
DEVICE = os.makedev(8, 1)


def process(pid, birth):
    return {
        "pid": pid,
        "start_time_monotonic_ns": str(birth),
        "generation_domain": OBSERVER["EXACT"],
    }


def observation(db, writer, parent, executable_inode):
    # Every writer has root credentials and replaces the same path and inode.
    pid = writer["pid"]
    exec_id = f"exec:{BOOT}:2000000000:{pid}:{pid}"
    event_id = f"mutation:{BOOT}:3000000000:{pid}:{pid}"
    path = {
        "encoding": "unix_bytes",
        "kind": "absolute",
        "value": TARGET.encode().hex(),
    }
    root = {"uid": 0, "gid": 0, "effective_uid": 0, "effective_gid": 0}
    execution = {"event_id": exec_id, "parent": parent, "process": writer}
    started = {
        **execution,
        "timestamp": {"source_monotonic_ns": 2_000_000_000},
        "user": {"user_id": "0"},
    }
    replacement = {
        "event_id": event_id,
        "process": writer,
        "execution": {"state": "exact", "event_id": exec_id},
        "timestamp": {"source_monotonic_ns": 3_000_000_000},
        "entry_monotonic_ns": 2_900_000_000,
        "mutation": {"operation": "rename"},
        "path": path,
        "file": {"device_major": 8, "device_minor": 1, "inode": "30"},
        "executable_file": {
            "device_major": 8,
            "device_minor": 1,
            "inode": str(executable_inode),
        },
        "entry_credentials": root,
        "completion_credentials": root,
    }
    for event in (started, replacement):
        seq = db.execute(
            "INSERT INTO events(body) VALUES (?)", (json.dumps({"event": event}),)
        ).lastrowid
        db.execute(
            "INSERT INTO subjects VALUES (?, ?, ?, ?, ?)",
            (
                seq,
                BOOT,
                writer["generation_domain"],
                pid,
                writer["start_time_monotonic_ns"],
            ),
        )
    return {
        "alert_id": f"finding-{pid}",
        "event_id": event_id,
        "rule_id": "DA-PERSIST-CRON-RENAME",
        "file_context": {
            "boot_session_id": BOOT,
            "observed_execution": execution,
            "process": writer,
            "path": path,
            "operation": "renamed",
            "device_id": str(DEVICE),
            "inode": "30",
            "trigger_event_id": event_id,
        },
    }


class PackageAttribution(unittest.TestCase):
    def test_concurrent_writers_stay_outside_package_group(self):
        db = sqlite3.connect(":memory:")
        self.addCleanup(db.close)
        db.executescript("""
            CREATE TABLE events (sequence INTEGER PRIMARY KEY, body TEXT);
            CREATE TABLE subjects (sequence INTEGER, boot TEXT, domain TEXT, pid INTEGER, birth TEXT);
        """)
        apt = process(10, 1_000_000_000)
        begin = {
            "apt": {"pid": 10, "ticks": OBSERVER["CLOCK_TICKS"], "boot": BOOT},
            "dpkg": [DEVICE, 20],
            "start": 1_500_000_000,
        }
        end = {"clock": 3_500_000_000}
        dpkg = observation(db, process(11, 1_600_000_000), apt, 20)
        independent = observation(
            db, process(12, 1_600_000_000), process(40, 1_000_000_000), 20
        )
        reused_parent_pid = observation(
            db, process(13, 1_600_000_000), process(10, 500_000_000), 20
        )
        other_executable = observation(db, process(14, 1_600_000_000), apt, 99)
        originals = [independent, dpkg, reused_parent_pid, other_executable]

        candidates = OBSERVER["anchored"](db, begin, end, originals)
        members = OBSERVER["associated"](candidates, begin, end)
        self.assertEqual(
            [
                (alert["alert_id"], path, role, anchor)
                for alert, path, role, _, anchor in members
            ],
            [(dpkg["alert_id"], TARGET, "approved_observation", dpkg["event_id"])],
        )


if __name__ == "__main__":
    unittest.main()
