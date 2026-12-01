"""Synthetic attribution regression for the local APT observer. Runs without root."""

from copy import deepcopy
import json
import os
from pathlib import Path
import runpy
import sqlite3
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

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


def unix_path(text):
    return {"encoding": "unix_bytes", "value": text.encode().hex()}


def object_at(inode):
    return {"device_major": 8, "device_minor": 1, "inode": str(inode)}


class FrontendAttribution(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.executescript("""
            CREATE TABLE events(sequence INTEGER PRIMARY KEY, boot TEXT, domain TEXT, source TEXT, recorded INTEGER, body TEXT);
            CREATE TABLE subjects(sequence INTEGER, boot TEXT, domain TEXT, pid INTEGER, birth TEXT);
            CREATE TABLE state(key TEXT, value INTEGER);
            INSERT INTO state VALUES('dropped', 0);
            CREATE TABLE sessions(id INTEGER, ended INTEGER);
            INSERT INTO sessions VALUES(1, NULL);
        """)
        self.root = process(10, 1_000_000_000)
        self.child = process(11, 2_000_000_000)
        self.manager = self.actor(self.root)
        self.started = {
            "event_id": "exec:root",
            "process": self.root,
            "user": {"user_id": "0"},
            "timestamp": {"observed_unix_ns": 10},
        }
        self.launch = {
            "event_id": "interpreter:root",
            "exec_event_id": "exec:root",
            "execution_epoch": "5",
            "process": self.root,
            "interpreter": object_at(20),
            "evidence": {
                "kind": "kernel_script_launch",
                "requested_path": unix_path("/usr/bin/unattended-upgrade"),
                "handoffs": [{"script": object_at(90), "interpreter": object_at(20)}],
            },
        }
        self.fork = {
            "event_id": "fork:worker",
            "process": self.child,
            "parent": self.root,
            "timestamp": {"source_monotonic_ns": 2_000_000_001},
        }

    def actor(self, identity):
        return {
            "pid": identity["pid"],
            "ticks": OBSERVER["birth_ticks"](identity),
            "boot": BOOT,
            "image": [DEVICE, 20],
        }

    def add(self, kind, event):
        seq = self.db.execute(
            "INSERT INTO events(boot,domain,source,recorded,body) VALUES(?,?,?,?,?)",
            (
                BOOT,
                OBSERVER["EXACT"],
                event["event_id"],
                10,
                json.dumps({"event_type": kind, "event": event}),
            ),
        ).lastrowid
        actor = event["process"]
        self.db.execute(
            "INSERT INTO subjects VALUES(?,?,?,?,?)",
            (
                seq,
                BOOT,
                OBSERVER["EXACT"],
                actor["pid"],
                actor["start_time_monotonic_ns"],
            ),
        )

    def test_installed_script_and_interpreter_must_match_the_kernel_launch(self):
        self.add("process_exec", self.started)
        check = OBSERVER["unattended_launch"]
        script = "/usr/bin/unattended-upgrade"

        def manifest(path, pkg):
            expected = {
                script: ("unattended-upgrades", 90),
                "/usr/bin/python3.13": ("python3.13-minimal", 20),
            }
            name, inode = expected[str(path)]
            self.assertEqual(pkg, name)
            return [DEVICE, inode], 1

        with patch.object(
            Path, "resolve", return_value=Path("/usr/bin/python3.13")
        ), patch.object(
            Path, "stat", return_value=SimpleNamespace(st_dev=DEVICE, st_ino=20)
        ), patch.dict(
            check.__globals__, distro_file=manifest
        ):
            self.assertIsNone(check(self.db, [self.manager]))
            self.add("interpreter_activity", self.launch)
            self.assertEqual(check(self.db, [self.manager])[1]["exec"], "exec:root")
            for label, value in [
                ("path", unix_path("/opt/other.py")),
                ("script", object_at(91)),
                ("interpreter", object_at(21)),
                ("exec", "exec:unrelated"),
            ]:
                with self.subTest(label):
                    self.db.execute("SAVEPOINT invalid")
                    changed = deepcopy(self.launch)
                    if label == "path":
                        changed["evidence"]["requested_path"] = value
                    elif label == "exec":
                        changed["exec_event_id"] = value
                    else:
                        changed["evidence"]["handoffs"][0][label] = value
                    self.add("interpreter_activity", changed)
                    self.assertIsNone(check(self.db, [self.manager]))
                    self.db.execute("ROLLBACK TO invalid")
                    self.db.execute("RELEASE invalid")

    def test_steps_require_the_original_fork_and_continuous_history(self):
        self.add("process_exec", self.started)
        self.add("interpreter_activity", self.launch)
        begin = {
            "apt": self.manager,
            "start": 2_000_000_100,
            "history_checkpoint": [1, 0],
            "frontend": {
                "event": "interpreter:root",
                "epoch": 5,
                "exec": "exec:root",
                "process": self.root,
            },
        }
        step = {
            "family": [self.manager, self.actor(self.child)],
            "start": 2_000_000_111,
            "end": 2_000_000_222,
            "archives": {"file.deb": "example"},
        }
        with tempfile.TemporaryDirectory() as tmp:
            job = Path(tmp)
            (job / "step-example").write_text(json.dumps(step))

            def steps():
                return OBSERVER["verified_steps"](
                    self.db, job, begin, {"clock": step["end"]}
                )

            self.assertEqual(steps(), [])
            self.add("process_fork", self.fork)
            self.assertEqual([s["parent"] for s in steps()], [self.child])
            step = steps()[0]
            check = OBSERVER["expected_exec_epoch"]
            self.assertTrue(
                check(
                    {
                        "platform": {
                            "metadata": {"kernel_exec_proof": {"self_exec_id": 6}}
                        }
                    },
                    step,
                )
            )
            self.assertFalse(
                check(
                    {
                        "platform": {
                            "metadata": {"kernel_exec_proof": {"self_exec_id": 7}}
                        }
                    },
                    step,
                )
            )
            self.assertFalse(check({}, step))
            for sql in [
                "UPDATE state SET value=value+1",
                "INSERT INTO sessions VALUES(2,NULL)",
                "DELETE FROM events WHERE source='interpreter:root'",
                "UPDATE events SET body=json_set(body,'$.event.parent.start_time_monotonic_ns','900000000') WHERE source='fork:worker'",
            ]:
                with self.subTest(sql):
                    self.db.execute("SAVEPOINT invalid")
                    self.db.execute(sql)
                    self.assertEqual(steps(), [])
                    self.db.execute("ROLLBACK TO invalid")
                    self.db.execute("RELEASE invalid")
            self.add(
                "process_exec",
                {
                    **self.started,
                    "event_id": "exec:other-python",
                    "process": self.child,
                },
            )
            self.assertEqual(steps(), [])

    def test_replacement_requires_old_image_exact_parent_and_unique_rename(self):
        self.add(
            "process_exec",
            {
                **self.started,
                "process": self.child,
                "parent": self.root,
                "timestamp": {"source_monotonic_ns": 2100},
            },
        )
        creds = {"uid": 0, "gid": 0, "effective_uid": 0, "effective_gid": 0}
        mutation = {
            "event_id": "mutation:swap",
            "process": self.child,
            "timestamp": {"source_monotonic_ns": 2300},
            "entry_monotonic_ns": 2200,
            "entry_credentials": creds,
            "completion_credentials": creds,
            "execution": {"state": "exact", "event_id": "exec:root"},
            "path": unix_path("/usr/bin/dpkg"),
            "directory": object_at(5),
            "executable_file": object_at(20),
            "file": object_at(25),
            "mutation": {
                "operation": "rename",
                "previous": {
                    "directory": object_at(5),
                    "name": unix_path("dpkg.dpkg-new"),
                },
            },
        }
        step = {
            "apt": self.manager,
            "start": 2000,
            "end": 3000,
            "archives": {"update.deb": "dpkg"},
        }
        begin = {"apt": self.manager, "wall": 0, "dpkg": [DEVICE, 20]}

        def link(new_inode=25):
            return OBSERVER["dpkg_transition"](
                self.db, begin, {"wall": 100}, [step], [DEVICE, new_inode]
            )

        self.assertIsNone(link())
        self.add("file_mutation", mutation)
        self.assertEqual(link(), (2300, step["archives"]))
        self.assertIsNone(link(99))
        image = {**begin, "transition": ([DEVICE, 25], 2300)}
        after = {
            **mutation,
            "executable_file": object_at(25),
            "entry_monotonic_ns": 2700,
        }
        records = {"exec:root": {"timestamp": {"source_monotonic_ns": 2500}}}
        self.assertTrue(OBSERVER["permitted_image"](after, records, image))
        self.assertFalse(OBSERVER["permitted_image"](after, records, begin))
        records["exec:root"]["timestamp"]["source_monotonic_ns"] = 2250
        self.assertFalse(OBSERVER["permitted_image"](after, records, image))
        for field, value in [
            ("executable_file.inode", "21"),
            ("mutation.previous.name.value", "other".encode().hex()),
            ("entry_credentials.uid", 1000),
            ("execution.state", "unknown"),
        ]:
            self.db.execute("SAVEPOINT invalid")
            self.db.execute(
                "UPDATE events SET body=json_set(body,?,?) WHERE source='mutation:swap'",
                ("$.event." + field, value),
            )
            self.assertIsNone(link(), field)
            self.db.execute("ROLLBACK TO invalid")
            self.db.execute("RELEASE invalid")
        step["apt"] = {**self.manager, "ticks": 0}
        self.assertIsNone(link())
        step["apt"] = self.manager
        self.add("file_mutation", {**mutation, "event_id": "mutation:second"})
        self.assertIsNone(link())


if __name__ == "__main__":
    unittest.main()
