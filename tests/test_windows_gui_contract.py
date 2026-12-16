"""Модель решений #61. Нет удалённых вызовов, создания задач и процессов."""
from dataclasses import asdict, dataclass, replace
import hashlib
import json
import math
import sys
from pathlib import Path, PureWindowsPath
import re
import sqlite3
import tempfile

from ci.windows_gui_console import Console, demo, run_demo
from unittest.mock import patch
import unittest

from ssh_relay_verified_identity import matches, validate_expected


@dataclass(frozen=True)
class Intent:
    operation: str
    sid: str
    session: int
    logon: str
    path: str
    digest: str
    cwd: str
    argv: tuple[str, ...]
    level: str = "ordinary"


class Model:
    """Разрешение здесь задаёт стенд. Настоящее согласие должен хранить владелец."""

    def __init__(self, identity, approved, deadline, database=None):
        self.identity = dict(identity)
        self.approved = approved
        self.deadline = deadline
        self.database = database
        self.consumed = False
        self.state = "not_started"
        self.window = "unknown"
        self.object_id = None

    def _same_target(self, identity):
        return validate_expected(identity) and all(
            self.identity[k] == identity[k] for k in (
                "remote_host", "remote_port", "remote_user", "host_key_algorithm", "remote_host_key_sha256",
            )
        )

    def start(self, identity, observed, now, *, unlocked=True, count=1, interrupted=False, protocol=0):
        if any(type(x) not in (int, float) or not math.isfinite(x) or x < 0 for x in (now, self.deadline)):
            return False
        if self.consumed or self.approved is None or now >= self.deadline:
            return False
        if not validate_expected(identity) or not matches(self.identity, identity):
            return False
        if (unlocked is not True or type(count) is not int or count != 1 or observed != self.approved
                or type(protocol) is not int or protocol != 0):
            return False
        if (type(observed.session) is not int or not 0 < observed.session < 0xFFFFFFFF
                or observed.level != "ordinary" or not observed.logon
                or not re.fullmatch(r"S-1-5-21-(?:\d+-){3}\d+", observed.sid)
                or not re.fullmatch("[0-9a-f]{64}", observed.digest)
                or not re.fullmatch("[a-zA-Z0-9-]{1,64}", observed.operation)
                or type(observed.argv) is not tuple
                or any(type(arg) is not str or "\0" in arg for arg in observed.argv)):
            return False
        for name in (observed.path, observed.cwd):
            path = PureWindowsPath(name)
            if (not path.is_absolute() or not re.fullmatch("[A-Za-z]:", path.drive)
                    or ".." in path.parts or ":" in name[2:] or "\0" in name):
                return False
        if PureWindowsPath(observed.path).suffix.lower() != ".exe":
            return False
        if self.database is not None:
            data = json.dumps([self.identity, asdict(observed), self.deadline], sort_keys=True).encode()
            try:
                with self.database:
                    self.database.execute("CREATE TABLE IF NOT EXISTS spent (id TEXT PRIMARY KEY, digest TEXT)")
                    self.database.execute("INSERT INTO spent VALUES (?,?)",
                                          (observed.operation, hashlib.sha256(data).hexdigest()))
            except sqlite3.Error:
                return False
        self.consumed = True
        self.state = "unknown"
        if not interrupted:
            self.object_id = observed.operation
            self.state = "accepted"
        return True

    def observe(self, identity, target, *, process_verified, owner_confirms=False):
        if not self.consumed or target != self.approved or not self._same_target(identity):
            return
        if process_verified is True:
            self.state = "observed"
        if owner_confirms is True:
            self.window = "confirmed"

    def cleanup(self, identity, object_id, definition):
        if not self._same_target(identity):
            return False
        if not self.object_id or object_id != self.object_id or definition != self.approved:
            return False
        self.object_id = None
        return True


class GuiContractTests(unittest.TestCase):
    def setUp(self):
        self.pin = dict(schema_version=1, remote_host="198.51.100.42", remote_port=22,
                        remote_user="donpedro", host_key_algorithm="ssh-ed25519",
                        remote_host_key_sha256="SHA256:" + "A" * 43, trusted_known_hosts=True,
                        daemon_instance_id="00000000-0000-4000-8000-000000000001",
                        connection_generation=2, daemon_source_sha="a" * 40)
        self.target = Intent("launch-1", "S-1-5-21-1-2-3-1001", 2, "login-1",
                             r"C:\Example\Demo.exe", "b" * 64, r"C:\Example", ("sample.txt",))
        self.model = Model(self.pin, self.target, 60)

    def test_refuse_without_current_owner_and_console(self):
        for opts in (dict(unlocked=False), dict(count=0), dict(count=2)):
            self.assertFalse(self.model.start(self.pin, self.target, 10, **opts))
        self.assertFalse(self.model.start(self.pin, self.target, 60))
        self.assertFalse(Model(self.pin, None, 60).start(self.pin, self.target, 10))
        for target in (replace(self.target, session=0), replace(self.target, level="elevated")):
            self.assertFalse(Model(self.pin, target, 60).start(self.pin, target, 10))
        self.assertFalse(self.model.consumed)

    def test_refuse_changed_target_and_reconnected_daemon(self):
        for key in self.pin:
            pin = dict(self.pin)
            del pin[key]
            self.assertFalse(self.model.start(pin, self.target, 1))
        for changes in (dict(connection_generation=3), dict(remote_user="other"),
                        dict(remote_host_key_sha256="SHA256:" + "B" * 43), dict(remote_port=2222)):
            self.assertFalse(self.model.start({**self.pin, **changes}, self.target, 1))
        for changes in (dict(sid="other"), dict(session=3), dict(logon="login-2"),
                        dict(path="other.exe"), dict(argv=("other",)), dict(digest="a" * 64),
                        dict(cwd="other"), dict(operation="launch-2"), dict(level="elevated")):
            self.assertFalse(self.model.start(self.pin, replace(self.target, **changes), 1))
        self.assertFalse(self.model.consumed)

    def test_no_retry_after_unknown(self):
        self.assertTrue(self.model.start(self.pin, self.target, 1, interrupted=True))
        self.assertEqual("unknown", self.model.state)
        self.assertFalse(self.model.start(self.pin, self.target, 2))
        self.assertFalse(self.model.cleanup(self.pin, None, self.target))

    def test_observed_is_not_visible_and_cleanup_is_scoped(self):
        self.assertTrue(self.model.start(self.pin, self.target, 1))
        self.model.observe(self.pin, self.target, process_verified=True)
        self.assertEqual("observed", self.model.state)
        self.assertEqual("unknown", self.model.window)
        changed = replace(self.target, session=3)
        self.model.observe(self.pin, changed, process_verified=True, owner_confirms=True)
        self.assertEqual("unknown", self.model.window)
        self.model.observe(self.pin, self.target, process_verified=True, owner_confirms=True)
        self.assertEqual("confirmed", self.model.window)
        self.assertFalse(self.model.cleanup(self.pin, "foreign", self.target))
        self.assertFalse(self.model.cleanup(self.pin, self.target.operation, changed))
        self.assertTrue(self.model.cleanup(self.pin, self.target.operation, self.target))
        self.assertFalse(self.model.start(self.pin, self.target, 2))

    def test_refuse_unsafe_or_ambiguous_intent_even_if_prepared(self):
        for changes in (dict(path=r"\\host\share\x.exe"), dict(path=r"C:\test\..\x.exe"),
                        dict(cwd="relative"), dict(path=r"C:\work\demo.cmd"), dict(argv=("x\0",)),
                        dict(session=True), dict(sid="donpedro"), dict(digest="short")):
            value = replace(self.target, **changes)
            self.assertFalse(Model(self.pin, value, 60).start(self.pin, value, 1))
        for kw in (dict(count=True), dict(unlocked=1), dict(protocol=2)):
            self.assertFalse(self.model.start(self.pin, self.target, 10, **kw))
        self.assertFalse(self.model.start(self.pin, self.target, float("nan")))

    def test_disconnected_owner_cannot_reuse_consumed_operation(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "operations.db"
            for attempt in (0, 1):
                db = sqlite3.connect(path)
                try:
                    model = Model(self.pin, self.target, 60, db)
                    self.assertEqual(model.start(self.pin, self.target, 5, interrupted=True), attempt == 0)
                    self.assertEqual(db.execute("SELECT COUNT(*) FROM spent").fetchone()[0], 1)
                finally:
                    db.close()
            self.assertNotIn(self.target.path.encode(), path.read_bytes())
            self.assertFalse(Model(self.pin, self.target, 60, db).start(self.pin, self.target, 6))

    def test_readback_and_cleanup_require_same_host_after_reconnect(self):
        self.assertTrue(self.model.start(self.pin, self.target, 2))
        changed = dict(self.pin, remote_host_key_sha256="SHA256:"+"C"*43)
        self.model.observe(changed, self.target, process_verified=True, owner_confirms=True)
        self.assertEqual((self.model.state, self.model.window), ("accepted", "unknown"))
        self.assertFalse(self.model.cleanup(changed, self.target.operation, self.target))
        restored = dict(self.pin, connection_generation=4)
        self.model.observe(restored, self.target, process_verified=True)
        self.assertEqual(self.model.state, "observed")
        self.assertTrue(self.model.cleanup(restored, self.target.operation, self.target))


class ConsoleTests(unittest.TestCase):
    def setUp(self):
        self.base = Console(2, "f"*64, 123, 2, 0, 0, 1, False)

    @unittest.skipUnless(sys.platform == "win32" and sys.maxsize > 2**32, "Нужна 64-разрядная Windows")
    def test_native_session_and_token_match(self):
        from ci.windows_gui_console import snapshot, process_session
        facts = snapshot()
        self.assertEqual(facts.session, process_session())
        self.assertEqual(len(facts.sid_hash), 64)
        self.assertTrue(facts.authentication)

    def test_denial_before_any_window(self):
        for changes in (dict(session=0), dict(console=3), dict(console=0xffffffff),
                        dict(protocol=2), dict(flags=0), dict(flags=-1), dict(elevated=True),
                        dict(authentication=0), dict(state=4)):
            current = replace(self.base, **changes)
            self.assertEqual(demo(lambda: current, self.fail), current.refusal())
            self.assertTrue(current.refusal())

    def test_denial_if_console_changed_before_prompt(self):
        for changes in (dict(authentication=234), dict(sid_hash="a"*64), dict(flags=0)):
            snapshots = iter([self.base, replace(self.base, **changes)])
            self.assertEqual(demo(lambda: next(snapshots), self.fail, show=lambda _: None),
                             "context_changed")

    def test_one_prompt_with_persistent_reference(self):
        for button, expected in ((6, "owner_confirmed"), (7, "code_mismatch"),
                                 (2, "cancelled"), (0, "unverified"), (1, "unverified")):
            seen = []
            def ask(value):
                seen.append(("window", value))
                return button
            with self.subTest(button=button), patch("ci.windows_gui_console.secrets.randbelow", return_value=7):
                self.assertEqual(demo(lambda: self.base, ask, show=lambda v: seen.append(("console", v))),
                                 expected)
                self.assertEqual(seen, [("console", "0007"), ("window", "0007")])

    def test_expiry_and_context_change_override_yes(self):
        for elapsed, expected in ((59.9, "owner_confirmed"), (60, "expired"), (61, "expired")):
            times = iter([1, 1 + elapsed])
            self.assertEqual(demo(lambda: self.base, lambda _: 6, lambda: next(times),
                                  show=lambda _: None), expected)
        snapshots = iter([self.base, self.base, replace(self.base, authentication=234)])
        self.assertEqual(demo(lambda: next(snapshots), lambda _: 6, show=lambda _: None),
                         "context_changed")

    def test_no_dialog_when_input_or_reference_is_redirected(self):
        for input_tty, error_tty in ((True, False), (False, True), (False, False)):
            with patch("sys.stdin.isatty", return_value=input_tty), patch(
                "sys.stderr.isatty", return_value=error_tty
            ), patch("ci.windows_gui_console.snapshot", side_effect=AssertionError):
                self.assertEqual(run_demo(), "no_local_console")
