"""Синтетическая проверка #58. Реального исполнения, сети и повышения прав нет."""

import hashlib
import json
from pathlib import Path
import sqlite3
import sys
import tempfile
import unittest
import uuid

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from approval_owner import Ledger, Refusal
from ssh_relay_sudo_inspect import blocked_result, prepare_intent


class Scenario:
    """Решение на стенде задаёт тест. Внешний запрос задаёт только ID проверки."""

    def __init__(self, path, *, deny=()):
        self.path = path
        self.host = str(uuid.uuid4())
        self.now = 1_000
        self.facts = {
            "session": "example", "transport_source_sha": "a"*40, "transport_executable_sha256": "b"*64,
            "transaction_id": str(uuid.uuid4()), "deadline_unix_ms": self.now + 10_000,
            "expected_identity": dict(
                schema_version=1, trusted_known_hosts=True, daemon_source_sha="a"*40,
                remote_user="donpedro", remote_host="198.51.100.42", remote_port=22,
                host_key_algorithm="ssh-ed25519", remote_host_key_sha256="SHA256:"+"A"*43,
                daemon_instance_id=str(uuid.uuid4()), connection_generation=1),
        }
        self.owner = self.new_owner(deny)

    def new_owner(self, deny=()):
        return Ledger(1001, [1002], "inspect-only-test", self.host, ttl=10, blocked_hashes=deny,
                      canonicalizer=self.canonical, consume_check=self.check, clock=lambda: self.now/1000)

    def canonical(self, proposal):
        if type(proposal) is not dict or set(proposal) != {"probe_id"}:
            raise Refusal("BAD_PROPOSAL")
        prepared = prepare_intent(**self.facts, now_unix_ms=self.now, probe_id=proposal["probe_id"])
        document = json.loads(prepared.canonical_bytes)
        execution = json.dumps(document["execution_spec"], sort_keys=True, separators=(",", ":")).encode()
        return json.dumps(dict(
            policy_revision="inspect-only-test", execution_host_id=self.host, action="sudo_inspect",
            intent=document, command_sha256=hashlib.sha256(execution).hexdigest(),
        ), sort_keys=True, separators=(",", ":")).encode()

    def check(self, operation):
        if self.canonical({"probe_id": json.loads(operation)["intent"]["probe_id"]}) != operation:
            raise Refusal("CONTEXT_CHANGED")

    def propose(self, **proposal):
        reply = self.owner.handle("agent", 1002, dict(action="propose", operation=proposal))
        return {key: reply[key] for key in ("request_id", "operation_sha256")}

    def consume(self, bound):
        # Внешнему вызывающему этот метод не предоставляется. Проверяем только
        # одноразовое потребление и запись, даже в успешном случае daemon откажет.
        reply = self.owner.handle("agent", 1002, dict(action="consume", **bound))
        if reply["state"] != "consumed":
            raise Refusal("NOT_CONSUMED")
        db = sqlite3.connect(self.path)
        try:
            with db:
                db.execute("PRAGMA synchronous=FULL")
                db.execute("CREATE TABLE IF NOT EXISTS spent(txn TEXT PRIMARY KEY, grant_id UNIQUE, intent_hash)")
                db.execute("INSERT INTO spent VALUES(?,?,?)",
                           (self.facts["transaction_id"], reply["request_id"], reply["operation_sha256"]))
        except sqlite3.IntegrityError:
            raise Refusal("ALREADY_SPENT") from None
        finally:
            db.close()
        return blocked_result()


class InspectorTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.s = Scenario(Path(tmp.name) / "spent.db")

    def approved(self):
        bound = self.s.propose(probe_id="ufw_summary")
        self.s.owner.handle("decision", 1001, dict(action="decide", decision="approve", **bound))
        return bound

    def test_consumed_then_denied_even_after_restart(self):
        bound = self.approved()
        self.assertIs(self.s.consume(bound)["command_started"], False)
        with self.assertRaises(Refusal):
            self.s.consume(bound)
        self.s.owner.close()
        self.s.owner = self.s.new_owner()
        with self.assertRaisesRegex(Refusal, "ALREADY_SPENT"):
            self.s.consume(self.approved())
        raw = self.s.path.read_bytes()
        for marker in (b"donpedro", b"198.51.100.42", b"ufw", b"/usr/sbin"):
            self.assertNotIn(marker, raw)

    def test_deny_no_consent_or_extra_fields(self):
        for field in ("command", "approved", "grant", "argv", "transaction_id"):
            with self.assertRaises(Refusal):
                self.s.propose(probe_id="ufw_summary", **{field: "test"})
        bound = self.s.propose(probe_id="ufw_summary")
        with self.assertRaises(Refusal):
            self.s.owner.handle("decision", 1002, dict(action="decide", decision="approve", **bound))
        with self.assertRaises(Refusal):
            self.s.consume(bound)
        raw = self.s.canonical({"probe_id": "ufw_summary"})
        self.s.owner = self.s.new_owner([json.loads(raw)["command_sha256"]])
        with self.assertRaisesRegex(Refusal, "POLICY_DENY"):
            self.s.propose(probe_id="ufw_summary")
        self.assertFalse(self.s.path.exists())

    def test_cancel_expiry_and_target_drift(self):
        bound = self.approved()
        self.s.owner.handle("agent", 1002, dict(action="cancel", **bound))
        with self.assertRaises(Refusal):
            self.s.consume(bound)
        bound = self.approved()
        self.s.facts["expected_identity"]["connection_generation"] += 1
        with self.assertRaisesRegex(Refusal, "CONSUME_CONTEXT_CHANGED"):
            self.s.consume(bound)
        bound = self.approved()
        self.s.now += 10_000
        with self.assertRaisesRegex(Refusal, "REQUEST_EXPIRED"):
            self.s.consume(bound)
        self.assertFalse(self.s.path.exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
