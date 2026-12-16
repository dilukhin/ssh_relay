"""Проверки очереди Windows и клиента relay без сетевых соединений."""

import contextlib
import io
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
from unittest.mock import patch
import uuid

import ssh_relay as relay
import ssh_relay_windows_jobs as client
import ssh_relay_windows_worker as worker

SID = "S-1-5-21-1-2-3-1001"


class WindowsJobTests(unittest.TestCase):
    def setUp(self):
        self.db = sqlite3.connect(":memory:")
        self.addCleanup(self.db.close)
        self.db.row_factory = sqlite3.Row
        self.argv = [sys.executable, "-I", "-c", 'print("x"*300000);print("done");raise SystemExit(7)']
        self.epoch = uuid.uuid4().hex
        worker.initialize(self.db, SID, self.epoch, {"safe": self.argv})
        self.identity = dict(schema_version=1, remote_host="198.51.100.42", remote_port=22,
                             remote_user="donpedro", host_key_algorithm="ssh-ed25519",
                             remote_host_key_sha256="SHA256:" + "A" * 43, trusted_known_hosts=True,
                             daemon_instance_id=str(uuid.uuid4()), connection_generation=1,
                             daemon_source_sha="f" * 40)
        self.ops = []
        self.drop = False

    def request(self, session, action, **kwargs):
        if action == "status":
            return {"verified_identity": self.identity}
        self.assertEqual(action, "exec")
        self.assertEqual(kwargs["expected_verified_identity"], self.identity)
        self.assertRegex(kwargs["command"], r"^\.\\ssh_relay_jobs\\job.cmd [0-9a-f]+$")
        msg = json.loads(bytes.fromhex(kwargs["command"].split()[-1]))
        self.ops.append(msg["op"])
        reply = worker.request(self.db, SID, msg)
        if self.drop and msg["op"] == "start":
            raise relay.RelayError("Обрыв")
        return {"ok": True, "exit_code": 0, "verified_identity": self.identity,
                "stdout": json.dumps({"version": worker.VERSION, **reply})}

    def cli(self, op, *args, code=0):
        ns = relay.build_parser().parse_args(["job", op, "--windows", "--job", "test", *args])
        output, error = io.StringIO(), io.StringIO()
        with patch.object(relay, "read_session", return_value={}), patch.object(relay, "request_daemon", self.request):
            with contextlib.redirect_stdout(output), contextlib.redirect_stderr(error):
                result = ns.handler(ns)
        self.assertEqual(code, result, error.getvalue() + output.getvalue())
        return output.getvalue() or error.getvalue()

    def row(self):
        return self.db.execute("SELECT * FROM jobs").fetchone()

    def test_ready_time_is_stable_across_heartbeats(self):
        with patch.object(worker.time, "time", return_value=101):
            worker.initialize(self.db, SID, "second", {}, started=100)
        self.db.execute("UPDATE worker SET beat=123")
        with patch.object(worker.time, "time", return_value=125):
            row = worker.readiness(self.db, SID)
            self.assertEqual(row, {"status": "recent", "started_unix": 100,
                                   "ready_unix": 101, "last_beat_unix": 123})
            self.assertEqual(worker.readiness(self.db, "other"), {"status": "unknown"})
        with patch.object(worker.time, "time", return_value=133):
            self.assertEqual(worker.readiness(self.db, SID)["status"], "stale")
        self.db.execute("UPDATE worker SET beat=0")
        self.assertEqual(worker.readiness(self.db, SID)["status"], "stopped")
        self.assertEqual(worker.readiness(self.db, SID)["ready_unix"], 101)

    def test_legacy_or_interrupted_start_has_no_timing_claim(self):
        self.db.execute("UPDATE worker SET epoch='unrecorded'")
        self.assertEqual(worker.readiness(self.db, SID), {"status": "unknown"})
        self.db.execute("DROP TABLE worker_timing")
        self.assertEqual(worker.readiness(self.db, SID), {"status": "unknown"})
        worker.initialize(self.db, SID, "new", {"safe": self.argv})
        self.assertEqual(worker.readiness(self.db, SID)["status"], "recent")
        self.assertEqual(self.db.execute("SELECT COUNT(*) FROM worker_timing").fetchone()[0], 1)

    def test_invalid_times_are_unknown(self):
        for value in (0, "private", float("inf")):
            with self.subTest(value=value):
                self.db.execute("UPDATE worker_timing SET ready=?", (value,))
                self.assertEqual(worker.readiness(self.db, SID), {"status": "unknown"})

    def test_loss_then_read_after_daemon_restart(self):
        self.drop = True
        self.assertIn("unknown", self.cli("start", "safe", code=1))
        self.assertEqual(self.ops, ["probe", "start"])
        self.identity.update(daemon_instance_id=str(uuid.uuid4()), connection_generation=2)
        self.assertEqual(json.loads(self.cli("status"))["instance"], self.row()["instance"])
        self.cli("start", "safe", code=1)
        self.assertEqual(self.ops.count("start"), 1)
        self.identity["remote_host_key_sha256"] = "SHA256:" + "B" * 43
        self.cli("status", code=1)

    def test_timeout_completion_log_and_code(self):
        self.cli("start", "safe")
        self.cli("wait", "--timeout", "0.01", code=124)
        self.assertEqual(self.row()["cancel"], 0)
        worker.execute(self.db, self.row(), self.argv)
        self.assertEqual(len(self.row()["log"]), worker.LIMIT)
        self.assertEqual(self.cli("tail", "--lines", "1").strip(), "done")
        self.assertEqual(json.loads(self.cli("wait", code=7))["exit_code"], 7)
        self.cli("stop", "--confirm-stop", self.row()["instance"], code=1)

    def test_stop_bound_to_instance(self):
        self.cli("start", "safe")
        self.cli("stop", code=1)
        self.cli("stop", "--confirm-stop", "0" * 32, code=1)
        self.assertFalse(self.row()["cancel"])
        self.cli("stop", "--confirm-stop", self.row()["instance"])
        with patch.object(worker.subprocess, "Popen") as start:
            worker.execute(self.db, self.row(), self.argv)
            start.assert_not_called()
        self.assertEqual(self.row()["state"], "not_started")

    def test_worker_crash_does_not_resubmit(self):
        self.cli("start", "safe")
        with self.assertRaises(ValueError):
            worker.initialize(self.db, SID + "1", self.epoch, {})
        worker.initialize(self.db, SID, uuid.uuid4().hex, {})
        self.assertEqual(json.loads(self.cli("status", code=1))["state"], "unknown")
        self.cli("start", "safe", code=1)
        self.assertEqual(self.ops.count("start"), 1)

    def test_no_shell_no_unverified_target(self):
        self.cli("start", "safe & exit", code=1)
        self.assertFalse(self.ops)
        self.cli("start", "absent", code=1)
        self.identity["trusted_known_hosts"] = False
        self.cli("start", "safe", code=1)
        self.assertEqual(self.ops, ["probe"])
        self.assertIsNone(self.row())

    def test_changed_command_or_worker_rejected(self):
        msg = dict(version=1, name="test", target="f"*64, op="start", recipe="safe",
                   epoch=self.epoch, command_sha256="0"*64)
        self.assertEqual(worker.request(self.db, SID, msg)["error"], "changed")
        msg.update(epoch="0"*32, command_sha256=worker.digest(self.argv))
        self.assertEqual(worker.request(self.db, SID, msg)["error"], "changed")
        self.assertIsNone(self.row())

    def test_catalog_requires_absolute_executable_and_arguments(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "jobs.json"
            for value in ([], {}, {"run": ["file.exe"]}, {"run": ["bad.cmd"]},
                          {"run": [1]}, {"run": "command"}, {"a&b": ["x.exe"]}):
                path.write_text(json.dumps(value))
                with self.assertRaises(ValueError):
                    worker.catalog(path)

    def test_worker_offline_and_failed_launch(self):
        self.db.execute("UPDATE worker SET beat=0")
        self.db.commit()
        self.assertIn("not_started", self.cli("start", "safe", code=1))
        self.assertIsNone(self.row())
        worker.initialize(self.db, SID, uuid.uuid4().hex, {"safe": self.argv})
        self.cli("start", "safe")
        with patch.object(worker.subprocess, "Popen", side_effect=OSError):
            worker.execute(self.db, self.row(), self.argv)
        self.assertEqual(json.loads(self.cli("wait", code=1))["state"], "not_started")

    def test_untrusted_reply_cannot_print_arbitrary_fields(self):
        original = worker.request

        def tamper(db, sid, msg):
            result = original(db, sid, msg)
            if msg["op"] == "start":
                result["unexpected"] = "private-marker"
            return result

        with patch.object(worker, "request", tamper):
            error = self.cli("start", "safe", code=1)
        self.assertIn("unknown", error)
        self.assertNotIn("private-marker", error)
        self.assertEqual(self.ops, ["probe", "start"])

    def test_wait_rejects_replaced_instance(self):
        self.cli("start", "safe")
        with patch.object(client.time, "sleep", side_effect=lambda _: self.db.execute(
                "UPDATE jobs SET instance=?", (uuid.uuid4().hex,)) and self.db.commit()):
            self.assertIn("экземпляр", self.cli("wait", "--timeout", "2", code=1))

    def test_stop_running_is_a_request_until_confirmed(self):
        self.cli("start", "safe")
        self.db.execute("UPDATE jobs SET state='running'")
        self.db.commit()
        self.cli("stop", "--confirm-stop", self.row()["instance"])
        self.assertEqual(self.row()["cancel"], 1)
        self.assertEqual(self.row()["state"], "running")
        self.assertEqual(self.ops, ["probe", "start", "stop"])
