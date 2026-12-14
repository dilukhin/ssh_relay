"""Модель решений #61. Нет удалённых вызовов, создания задач и процессов."""
from dataclasses import dataclass, replace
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

    def __init__(self, identity, approved, deadline):
        self.identity = dict(identity)
        self.approved = approved
        self.deadline = deadline
        self.consumed = False
        self.state = "not_started"
        self.window = "unknown"
        self.object_id = None

    def start(self, identity, observed, now, *, unlocked=True, count=1, interrupted=False):
        if self.consumed or self.approved is None or now >= self.deadline:
            return False
        if not validate_expected(identity) or not matches(self.identity, identity):
            return False
        if not unlocked or count != 1 or observed != self.approved:
            return False
        if observed.session <= 0 or observed.level != "ordinary":
            return False
        self.consumed = True
        self.state = "unknown"
        if not interrupted:
            self.object_id = observed.operation
            self.state = "accepted"
        return True

    def observe(self, target, *, process_verified, owner_confirms=False):
        if not self.consumed or target != self.approved:
            return
        if process_verified:
            self.state = "observed"
        if owner_confirms:
            self.window = "confirmed"

    def cleanup(self, object_id, definition):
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
        self.assertFalse(self.model.cleanup(None, self.target))

    def test_observed_is_not_visible_and_cleanup_is_scoped(self):
        self.assertTrue(self.model.start(self.pin, self.target, 1))
        self.model.observe(self.target, process_verified=True)
        self.assertEqual("observed", self.model.state)
        self.assertEqual("unknown", self.model.window)
        changed = replace(self.target, session=3)
        self.model.observe(changed, process_verified=True, owner_confirms=True)
        self.assertEqual("unknown", self.model.window)
        self.model.observe(self.target, process_verified=True, owner_confirms=True)
        self.assertEqual("confirmed", self.model.window)
        self.assertFalse(self.model.cleanup("foreign", self.target))
        self.assertFalse(self.model.cleanup(self.target.operation, changed))
        self.assertTrue(self.model.cleanup(self.target.operation, self.target))
        self.assertFalse(self.model.start(self.pin, self.target, 2))
