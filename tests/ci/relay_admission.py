"""Опыт №78 с Ledger из opencode_permissions №47. Только фиксированный учебный счётчик."""

from contextlib import closing
from dataclasses import dataclass, replace
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
import uuid

from approval_owner import Ledger, Refusal
from ssh_relay_verified_identity import matches


@dataclass(frozen=True)
class Endpoint:
    # Заполняется координатором по проверенному каналу, а не из запроса.
    uid: int
    project: str
    instance: str
    channel: str
    client_build: str


class Trial:
    def __init__(self, path, owner, agent):
        self.path = path
        self.owner = owner
        self.clock = 100
        self.pin = dict(schema_version=1, trusted_known_hosts=True,
                        remote_host="198.51.100.42", remote_user="donpedro", remote_port=22,
                        host_key_algorithm="ssh-ed25519", remote_host_key_sha256="SHA256:" + "A" * 43,
                        daemon_instance_id=str(uuid.uuid4()), connection_generation=1,
                        daemon_source_sha="1" * 40)
        self.live = dict(self.pin)
        self.revision = "lab-v1"
        self.actor = Endpoint(agent, "alpha", "A", str(uuid.uuid4()), "2" * 40)
        self.ledger = Ledger(owner, [agent], self.revision, "fixture", ttl=5,
                             clock=lambda: self.clock, canonicalizer=self.prepare,
                             consume_check=self.check)
        with closing(sqlite3.connect(path)) as db:
            db.execute("CREATE TABLE IF NOT EXISTS operations("
                       "txn TEXT PRIMARY KEY, grant_id TEXT UNIQUE, state TEXT NOT NULL)")
        self.calls = 0

    def prepare(self, proposal):
        if proposal != {"probe": "count"} or not matches(self.pin, self.live):
            raise Refusal("BAD_PROPOSAL")
        return json.dumps(dict(policy_revision=self.revision, execution_host_id="fixture",
                               actor=vars(self.actor), ssh=self.live, action="count",
                               transaction=self.txn), sort_keys=True).encode()

    def check(self, original):
        if self.prepare({"probe": "count"}) != original:
            raise Refusal("CHANGED")

    def require(self, endpoint):
        if endpoint != self.actor:
            raise Refusal("WRONG_CHANNEL")

    def propose(self, endpoint, txn):
        self.require(endpoint)
        if hasattr(self, "ticket"):
            raise Refusal("ONE_REQUEST_PER_TRIAL")
        self.txn = txn
        self.deadline = self.clock + 5
        proposal = self.ledger.handle("agent", endpoint.uid,
                                      dict(action="propose", operation={"probe": "count"}))
        self.ticket = {key: proposal[key] for key in ("request_id", "operation_sha256")}

    def decide(self, uid, approve=True):
        self.ledger.handle("decision", uid, dict(self.ticket, action="decide",
                                                 decision="approve" if approve else "reject"))

    def revoke(self, endpoint):
        self.require(endpoint)
        self.ledger.handle("agent", endpoint.uid, dict(self.ticket, action="cancel"))

    def dispatch(self, endpoint, *, interrupt=None, witness=None):
        # Только обработчик ядра знает ticket. Потеря ответа не открывает слот заново.
        self.require(endpoint)
        snapshot = self.prepare({"probe": "count"})
        result = self.ledger.handle("agent", endpoint.uid, dict(self.ticket, action="consume"))
        if result["state"] != "consumed":
            raise Refusal("NO_DECISION")
        with closing(sqlite3.connect(self.path, timeout=1)) as db:
            db.execute("PRAGMA synchronous=FULL")
            with db:
                db.execute("INSERT INTO operations VALUES(?,?, 'unknown')",
                           (self.txn, self.ticket["request_id"]))
            if interrupt == "before":
                return
            if interrupt == "expiry":
                self.clock = self.deadline
            self.check(snapshot)
            if self.clock >= self.deadline:
                raise Refusal("EXPIRED_AFTER_RESERVE")
            # Имитация действия после устойчивого резервирования.
            self.calls += 1
            if witness is not None:
                witness()
            if interrupt == "after":
                return
            with db:
                db.execute("UPDATE operations SET state='completed' WHERE txn=?", (self.txn,))

    def result(self, endpoint):
        self.require(endpoint)
        with closing(sqlite3.connect(self.path)) as db:
            row = db.execute("SELECT grant_id, state FROM operations WHERE txn=?", (self.txn,)).fetchone()
            if row and row[0] != self.ticket["request_id"]:
                raise Refusal("WRONG_GRANT")
            return row[1] if row else "not_started"

    @staticmethod
    def review(path, txn):
        # Только для координатора опыта. Через канал заявки не вызывается.
        with closing(sqlite3.connect(path)) as db:
            row = db.execute("SELECT state FROM operations WHERE txn=?", (txn,)).fetchone()
            return row[0] if row else "not_started"


class AdmissionTests(unittest.TestCase):
    def make(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        gate = Trial(Path(tmp.name) / "trial.db", 1001, 1002)
        gate.propose(gate.actor, "one")
        return gate

    def test_same_uid_cannot_use_another_instance(self):
        t = self.make()
        with self.assertRaises(Refusal):
            t.decide(t.actor.uid)
        t.decide(t.owner)
        for change in (dict(project="beta"), dict(instance="A2"), dict(channel="other"),
                       dict(client_build="3" * 40), dict(uid=t.owner)):
            other = replace(t.actor, **change)
            for operation in (t.dispatch, t.revoke, t.result):
                with self.assertRaisesRegex(Refusal, "WRONG_CHANNEL"):
                    operation(other)
        t.dispatch(t.actor)
        with self.assertRaises(Refusal):
            t.dispatch(t.actor)
        self.assertEqual(t.calls, 1)
        self.assertEqual(t.result(t.actor), "completed")
        with self.assertRaises(Refusal):
            t.result(other)

    def test_refusal_before_execution(self):
        for fault in ("denied", "expired", "revoked", "policy", "key", "generation", "restart"):
            with self.subTest(fault=fault):
                t = self.make()
                t.decide(t.owner, fault != "denied")
                if fault == "expired":
                    t.clock += 5
                if fault == "revoked":
                    t.revoke(t.actor)
                if fault == "policy":
                    t.revision = "lab-v2"
                if fault == "generation":
                    t.live["connection_generation"] = 2
                if fault == "key":
                    t.live["remote_host_key_sha256"] = "SHA256:" + "B" * 43
                if fault == "restart":
                    t.live["daemon_instance_id"] = str(uuid.uuid4())
                with self.assertRaises(Refusal):
                    t.dispatch(t.actor)
                self.assertEqual(t.calls, 0)
                self.assertEqual(t.result(t.actor), "not_started")

    def test_expired_after_reservation(self):
        t = self.make()
        t.decide(t.owner)
        with self.assertRaisesRegex(Refusal, "EXPIRED_AFTER_RESERVE"):
            t.dispatch(t.actor, interrupt="expiry")
        self.assertEqual(t.calls, 0)
        with self.assertRaises(Refusal):
            t.dispatch(t.actor)

    def test_restart_after_reservation_never_repeats(self):
        for fault, calls, state in (("before", 0, "unknown"), ("after", 1, "unknown"),
                                    (None, 1, "completed")):
            with self.subTest(fault=fault):
                t = self.make()
                t.decide(t.owner)
                t.dispatch(t.actor, interrupt=fault)
                t.ledger.close()
                fresh = Trial(t.path, 1001, 1002)
                fresh.propose(fresh.actor, t.txn)
                fresh.decide(fresh.owner)
                with self.assertRaises(sqlite3.IntegrityError):
                    fresh.dispatch(fresh.actor)
                with self.assertRaisesRegex(Refusal, "WRONG_GRANT"):
                    fresh.result(fresh.actor)
                self.assertEqual(t.calls + fresh.calls, calls)
                self.assertEqual(Trial.review(t.path, t.txn), state)


if __name__ == "__main__":
    unittest.main()
