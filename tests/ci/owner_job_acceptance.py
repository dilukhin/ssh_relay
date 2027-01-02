"""Совместный испытательный запуск с журналом agent-safe и владельцем разрешения."""

import hashlib
import json
import shlex
import sqlite3
import os
from pathlib import Path
import threading
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import secrets
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import uuid

ROOT = Path(__file__).resolve().parents[2]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
from owner_job_gate import Dispatch, Refusal, adapter
from agent_safe.core.journal import Journal
import ssh_relay

RELAY = shlex.join([Path(sys.executable).as_posix(), (ROOT / "ssh_relay.py").as_posix()])
INSTALL = "DEBIAN_FRONTEND=noninteractive apt-get -y --reinstall install hello"
VERIFY = """dpkg-query -W -f='{"installed":true}' hello"""


def params(root, pin, current, command=INSTALL):
    # Эти числа моделируют роли в процессе. Они не подтверждают SID Windows.
    owner, agent = 1001, 1002
    if sys.platform == "linux" and os.environ.get("SSH_RELAY_SUDO_JOB_E2E") == "1":
        import pwd
        owner, agent = os.getuid(), pwd.getpwnam("nobody").pw_uid
    return dict(owner_uid=owner, agent_uid=agent,
                expected_state_json='{"assertions":{"installed":true}}',
                verify_remote_command=VERIFY, recovery_plan="Проверить dpkg --audit",
                host_id=str(uuid.uuid4()), relay=RELAY, journal=Journal(root),
                pin=pin, current=current, job_id=str(uuid.uuid4()), transaction_id=str(uuid.uuid4()),
                command=command, action="start")


def options(data):
    return dict(journal=data["journal"], relay_name="ci-sudo-job", job_id=data["job_id"],
                transaction_id=data["transaction_id"], expected_identity_file=str(data["pin"]),
                reason="Проверка одноразового допуска на изолированной Ubuntu")


def start(data, run):
    # Перехват только в стенде. Флаг адаптера сам по себе не пропускает вызов.
    with patch.object(adapter, "_run", run):
        return adapter.start(RELAY, data["command"], **options(data), host_label="ci",
                             expected_state_json=data["expected_state_json"],
                             verify_remote_command=data["verify_remote_command"],
                             recovery_plan=data["recovery_plan"],
                             approved=True)


class AdmissionTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        pin = root / "pin.json"
        self.identity = dict(schema_version=1, trusted_known_hosts=True, remote_user="donpedro",
                             remote_host="198.51.100.42", remote_port=22, host_key_algorithm="ssh-ed25519",
                             remote_host_key_sha256="SHA256:" + "A" * 43, daemon_source_sha="a"*40,
                             daemon_instance_id=str(uuid.uuid4()), connection_generation=1)
        pin.write_text(json.dumps(self.identity))
        self.data = params(root, pin, lambda: self.identity)

    def test_display_and_journal_are_bound(self):
        gate = Dispatch(**self.data)
        with self.assertRaises(Refusal):
            gate.review(gate.agent)
        view = gate.review(gate.uid)["review"]
        self.assertEqual(view["expected_state"]["assertions"], {"installed": True})
        self.assertEqual(view["daemon_source_sha"], self.identity["daemon_source_sha"])
        self.assertTrue(view["trusted_known_hosts"])
        self.assertIsNone(view["start_instance"])
        gate.decide(gate.uid, "approve")

        def check(argv, cwd, timeout):
            original = gate._previous()
            for group, field, replacement in (
                ("command", "verify_command_sha256", "0"*64),
                ("undo", "recovery_plan_sha256", "0"*64),
                ("expected_state", "assertions", {"installed": 1}),
                ("metadata", "original_target", {}),
            ):
                changed = json.loads(json.dumps(original))
                changed[group][field] = replacement
                gate.journal.append_raw(changed)
                with self.subTest(field=field), self.assertRaisesRegex(Refusal, "PLAN_CHANGED"):
                    gate.reserve(argv, cwd)
            self.assertFalse(gate.database.exists())
            raise Refusal("TEST_COMPLETE")
        with self.assertRaisesRegex(Refusal, "TEST_COMPLETE"):
            start(self.data, check)

    def test_stop_bound_to_observed_instance(self):
        gate = Dispatch(**self.data)
        gate.decide(gate.uid, "approve")

        def check(argv, cwd, timeout):
            gate.reserve(argv, cwd)
            record = gate._previous()
            meta = record["metadata"]
            witness = dict(schema_version=1, job_id=gate.job, transaction_id=gate.txn,
                           command_sha256=gate.command_hash, target=meta["original_target"],
                           boot_id=str(uuid.uuid4()), phase="start",
                           unit="ssh-relay-sudo-" + uuid.UUID(gate.job).hex + ".service")
            def record_instance(invocation):
                witness["invocation_id"] = invocation
                full = dict(witness, witness_sha256=hashlib.sha256(gate._encode(witness)).hexdigest())
                meta["sudo_job"] = adapter._summary({}, dict(state="running", start_witness=full), None)
                gate.journal.append_raw(record)
            record_instance("a"*32)
            data = dict(self.data, action="stop")
            stop = Dispatch(**data)
            self.assertEqual(stop.review(stop.uid)["review"]["start_instance"]["invocation_id"], "a"*32)
            stop.decide(stop.uid, "approve")
            record_instance("b"*32)
            with self.assertRaisesRegex(Refusal, "INSTANCE_CHANGED"):
                stop.reserve(stop.argv, cwd)
            fresh = Dispatch(**data)
            fresh.decide(fresh.uid, "approve")
            fresh.reserve(fresh.argv, cwd)
            with self.assertRaises(Refusal):
                fresh.reserve(fresh.argv, cwd)
            raise Refusal("TEST_COMPLETE")
        with self.assertRaisesRegex(Refusal, "TEST_COMPLETE"):
            start(self.data, check)

    def test_expiry_after_durable_consumption(self):
        now = [0]
        gate = Dispatch(**self.data, clock=lambda: now[0])
        gate.decide(gate.uid, "approve")
        def check(argv, cwd, timeout):
            def current():
                if gate.database.exists():
                    now[0] = 60
                return self.identity
            gate.current = current
            with self.assertRaisesRegex(Refusal, "REQUEST_EXPIRED"):
                gate.reserve(argv, cwd)
            with closing(sqlite3.connect(gate.database)) as db:
                self.assertEqual(db.execute("SELECT COUNT(*) FROM spent").fetchone()[0], 1)
            other = Dispatch(**self.data)
            other.decide(other.uid, "approve")
            with self.assertRaisesRegex(Refusal, "ALREADY_SPENT"):
                other.reserve(argv, cwd)
            raise Refusal("TEST_COMPLETE")
        with self.assertRaisesRegex(Refusal, "TEST_COMPLETE"):
            start(self.data, check)

    def test_racing_independent_approvals_share_one_slot(self):
        gates = [Dispatch(**self.data) for _ in range(2)]
        for gate in gates:
            gate.decide(gate.uid, "approve")
        def check(argv, cwd, timeout):
            barrier = threading.Barrier(2)
            def reserve(gate):
                barrier.wait(timeout=5)
                try:
                    gate.reserve(argv, cwd)
                    return "one"
                except Refusal as exc:
                    return str(exc)
            with ThreadPoolExecutor(2) as pool:
                self.assertCountEqual(pool.map(reserve, gates), ["one", "ALREADY_SPENT"])
            raise Refusal("TEST_COMPLETE")
        with self.assertRaisesRegex(Refusal, "TEST_COMPLETE"):
            start(self.data, check)

    def test_denial_expiry_and_drift_before_send(self):
        now = [0]
        gate = Dispatch(**self.data, clock=lambda: now[0])
        with self.assertRaises(Refusal):
            Dispatch(**self.data, deny=[gate.command_hash])
        with self.assertRaises(Refusal):
            gate.decide(gate.agent, "approve")
        gate.decide(gate.uid, "approve")
        now[0] = 61

        def check(argv, cwd, timeout):
            with self.assertRaisesRegex(Refusal, "REQUEST_EXPIRED"):
                gate.reserve(argv, cwd)
            for field, value in (("connection_generation", 2), ("daemon_source_sha", "b"*40)):
                candidate = Dispatch(**self.data)
                candidate.decide(candidate.uid, "approve")
                with patch.dict(self.identity, {field: value}), self.assertRaises(Refusal):
                    candidate.reserve(argv, cwd)
            candidate = Dispatch(**self.data)
            candidate.decide(candidate.uid, "reject")
            with self.assertRaises(Refusal):
                candidate.reserve(argv, cwd)
            self.assertFalse(gate.database.exists())
            raise Refusal("TEST_COMPLETE")
        with self.assertRaisesRegex(Refusal, "TEST_COMPLETE"):
            start(self.data, check)

    def test_crash_after_commit_and_before_send(self):
        def check(argv, cwd, timeout):
            gate = Dispatch(**self.data)
            gate.decide(gate.uid, "approve")
            with self.assertRaises(Refusal):
                gate.reserve(argv + ["extra"], cwd)
            gate.reserve(argv, cwd)
            other = Dispatch(**self.data)
            other.decide(other.uid, "approve")
            with self.assertRaisesRegex(Refusal, "ALREADY_SPENT"):
                other.reserve(argv, cwd)
            raise Refusal("CRASH")
        with self.assertRaisesRegex(Refusal, "CRASH"):
            start(self.data, check)
        self.assertTrue(self.data["journal"].is_blocked())


def live_suite():
    import test_sudo_job_e2e as fixture

    # После обычных тестов новый случайный пароль получает только эта фикстура.
    # На рабочей машине обновлять пароль из испытательного сценария нельзя.
    if (os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted"
            or os.environ.get("SSH_RELAY_SUDO_JOB_E2E") != "1" or sys.platform != "linux"):
        raise RuntimeError("Нужна одноразовая Ubuntu в GitHub Actions.")
    fixture.PASSWORD = secrets.token_urlsafe(32)
    subprocess.run(["sudo", "-n", "chpasswd"], input=f"relayci:{fixture.PASSWORD}\n",
                   text=True, timeout=10, check=True)

    class Live(fixture.SudoJobE2E):
        def prepare(self, command):
            self.enterContext(patch.dict(os.environ, XDG_STATE_HOME=str(self.state),
                                         LOCALAPPDATA=str(self.state)))
            def current():
                return ssh_relay._core.request_daemon(self.session, "status")["verified_identity"]
            return params(self.root / str(uuid.uuid4()), self.pin, current, command)

        def test_lost(self):
            data = self.prepare(INSTALL)
            journal = data["journal"]
            gate = Dispatch(**data)
            gate.decide(gate.uid, "approve")
            run = adapter._run

            def drop_response(argv, cwd, timeout):
                gate.reserve(argv, cwd)
                # Обычный посторонний UID не может читать файлы владельца стенда.
                uid = subprocess.check_output(["sudo", "-n", "-u", "nobody", "--", "/usr/bin/id", "-u"])
                self.assertEqual(int(uid), gate.agent)
                self.assertNotEqual(int(uid), gate.uid)
                for path in (self.state / "ssh_relay/sessions/ci-sudo-job.json", journal.journal_path,
                             journal.block_path, gate.database):
                    self.assertTrue(path.is_file())
                    for mode in ("-r", "-w"):
                        probe = subprocess.run(["sudo", "-n", "-u", "nobody", "--",
                                                "/usr/bin/test", mode, str(path)])
                        self.assertEqual(probe.returncode, 1)
                result = run(argv, cwd, timeout)
                self.assertEqual(result["returncode"], 0)
                return dict(launched=True, returncode=None, stdout="", stderr="", error_type="TimeoutExpired")

            first = start(data, drop_response)
            self.assertEqual(first.status.value, "unexpected")
            self.assertTrue(journal.is_blocked())
            type(self).stop_daemon()
            type(self).start_daemon()
            final = adapter.observe(RELAY, **options(data), operation="wait", command_hash=gate.command_hash,
                                    verify_remote_command=VERIFY, poll_interval=1, wait_timeout=180)
            self.assertTrue(final.verification_complete)
            self.assertEqual(final.status.value, "done")
            self.assertFalse(journal.is_blocked())
            self.assertTrue(final.actual_state["installed"])
            if fixture.PASSWORD in journal.journal_path.read_text():
                self.fail("Испытательный пароль попал в журнал.")
            self.assertNotIn(INSTALL, journal.journal_path.read_text())

        def test_separate_stop(self):
            data = self.prepare("sleep 60")
            gate = Dispatch(**data)
            gate.decide(gate.uid, "approve")
            run = adapter._run

            def begin(argv, cwd, timeout):
                gate.reserve(argv, cwd)
                return run(argv, cwd, timeout)
            self.assertEqual(start(data, begin).status.value, "blocked")
            stop = Dispatch(**{**data, "action": "stop"})

            def end(argv, cwd, timeout):
                with self.assertRaises(Refusal):
                    gate.reserve(argv, cwd)
                with self.assertRaises(Refusal):
                    stop.reserve(argv, cwd)
                stop.decide(stop.uid, "approve")
                stop.reserve(argv, cwd)
                return run(argv, cwd, timeout)

            with patch.object(adapter, "_run", end):
                result = adapter.stop(RELAY, **options(data), approved=True, command_hash=gate.command_hash)
            self.assertTrue(result.metadata["sudo_job"]["stop_requested"])
            final = adapter.observe(RELAY, **options(data), operation="wait", command_hash=gate.command_hash,
                                    verify_remote_command=VERIFY, poll_interval=1, wait_timeout=30)
            self.assertEqual(final.metadata["sudo_job"]["exit_code"], 143)
            self.assertTrue(data["journal"].is_blocked())

    return unittest.TestSuite([Live("test_lost"), Live("test_separate_stop")])


if __name__ == "__main__":
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(AdmissionTests)
    if os.environ.get("SSH_RELAY_SUDO_JOB_E2E") == "1":
        if os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted":
            sys.exit("Требуется одноразовый стенд GitHub.")
        suite.addTests(live_suite())
    sys.exit(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())
