"""Регистрация учебного демона и строгая проверка двух сборок клиента (#78, #79)."""

from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

ROOT = Path(__file__).resolve().parents[1]
OLD, NEW = "1" * 40, "2" * 40


def run_fixture():
    # Только в дочернем процессе. Сеть SSH не используется.
    from daemon_fake_runner import FakeTransport, main

    class TestKey:
        def asbytes(self):
            return b"fixture"

        def get_name(self):
            return "ssh-ed25519"

    FakeTransport.get_remote_server_key = lambda self: TestKey()
    return main()


class ClientChangeTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.env = dict(os.environ, XDG_STATE_HOME=tmp.name, LOCALAPPDATA=tmp.name,
                        SSH_RELAY_SOURCE_SHA=OLD, PYTHONIOENCODING="utf-8")
        self.process = subprocess.Popen(
            [sys.executable, str(Path(__file__).resolve()), "--fixture"],
            cwd=self.root, env=self.env, stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(self.cleanup_process)
        path = self.root / "ssh_relay" / "sessions" / "ci-session.json"
        end = time.monotonic() + 10
        while not path.is_file():
            if self.process.poll() is not None or time.monotonic() >= end:
                self.fail("Учебный демон не зарегистрировался")
            time.sleep(0.03)

    def cleanup_process(self):
        if self.process.poll() is None:
            self.process.terminate()
            try:
                self.process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=5)

    def cli(self, build, *args):
        return subprocess.run(
            [sys.executable, str(ROOT / "ssh_relay.py"), *args, "--name", "ci-session"],
            cwd=self.root, env=dict(self.env, SSH_RELAY_SOURCE_SHA=build),
            stdin=subprocess.DEVNULL, capture_output=True, timeout=12)

    def preflight(self, build, code):
        proc = self.cli(build, "status", "--json")
        self.assertEqual(proc.returncode, code)
        reply = json.loads(proc.stdout)
        self.assertEqual(reply["operation_status"], "not_started" if code else "succeeded")
        return reply["verified_identity"]

    def test_same_profile_and_mixed_builds(self):
        # Контроль без разделения. Процессу достаточно обычного доступа к профилю.
        before = self.preflight(OLD, 0)
        self.assertEqual(before["daemon_source_sha"], OLD)
        self.assertEqual(before["connection_generation"], 1)
        self.assertIsNone(self.preflight(NEW, 10))
        self.assertEqual(self.cli(NEW, "status").returncode, 0)
        self.assertEqual(self.preflight(OLD, 0), before)
        self.assertIsNone(self.process.poll())
        self.assertEqual(self.cli(OLD, "stop").returncode, 0)
        self.assertEqual(self.process.wait(timeout=8), 0)


if __name__ == "__main__":
    if sys.argv[1:] == ["--fixture"]:
        raise SystemExit(run_fixture())
    unittest.main()
