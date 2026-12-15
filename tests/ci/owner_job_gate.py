"""Испытательный допуск #52. Только для связки зафиксированных версий на Ubuntu."""

from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3

from approval_owner import Ledger, Refusal, canonical
from agent_safe.adapters import ssh_relay_sudo_job as adapter

import ssh_relay_verified_identity as identity


def digest(data):
    return hashlib.sha256(data).hexdigest()


class Dispatch:
    """Сверяет фактический вызов адаптера после записи журнала, до отправки."""

    def __init__(self, *, owner_uid, agent_uid, host_id, relay, journal, pin, current,
                 job_id, transaction_id, command, action, deny=(), clock=None):
        self.journal = journal
        self.uid, self.agent = owner_uid, agent_uid
        self.job, self.txn, self.action = job_id, transaction_id, action
        self.command_hash = digest(command.encode())
        self.pin, self.current = pin, current
        self.expected = adapter._read_identity(pin)
        self.database = journal.root / "consumed.db"
        self.argv = adapter._build(
            relay, action, relay_name="ci-sudo-job", job_id=job_id, transaction_id=transaction_id,
            identity_file=str(pin), command_hash=self.command_hash, remote_command=command,
        )
        self.binary = Path(self.argv[0])
        self.cli = Path(self.argv[1])
        self.policy = self.revision()
        operation = dict(
            schema=1, action="sudo_job." + action, job_id=job_id, transaction_id=transaction_id,
            command=command, command_sha256=self.command_hash, argv=self.argv,
            executable=str(self.binary), cwd=str(journal.root), execution_host_id=host_id,
            policy_revision=self.policy, ssh_identity={k: v for k, v in self.expected.items()
                if k not in ("schema_version", "trusted_known_hosts", "daemon_source_sha")},
        )
        self.raw = canonical(operation)
        self.ledger = Ledger(owner_uid, [agent_uid], self.policy, host_id, blocked_hashes=deny,
                             consume_check=self.check, **({"clock": clock} if clock else {}))
        proposal = self.ledger.handle("agent", self.agent, {"action": "propose", "operation": operation})
        self.bound = {k: proposal[k] for k in ("request_id", "operation_sha256")}

    def revision(self):
        # Стандартный профиль Ledger не содержит SHA исходников daemon.
        return digest(json.dumps(["ci-52-v1", self.expected, digest(self.binary.read_bytes()),
                                  digest(self.cli.read_bytes())], sort_keys=True).encode())

    def check(self, raw):
        if (raw != self.raw or self.policy != self.revision()
                or not identity.matches(self.expected, adapter._read_identity(self.pin))
                or not identity.matches(self.expected, self.current())):
            raise Refusal("CONTEXT_CHANGED")

    def decide(self, uid, decision):
        return self.ledger.handle("decision", uid, dict(self.bound, action="decide", decision=decision))

    def reserve(self, argv, cwd):
        actual = json.loads(self.raw)
        if argv != actual["argv"] or str(cwd) != actual["cwd"] or not self.journal.is_blocked():
            raise Refusal("DISPATCH_CHANGED")
        pending = json.loads(self.journal.block_path.read_text(encoding="utf-8"))
        if pending.get("pending_txn_id") != self.txn:
            raise Refusal("WRONG_PENDING")
        record = adapter._previous(self.journal, self.txn, self.job, self.command_hash)
        info = record["metadata"]["sudo_job"]
        if self.action == "start" and info.get("contract_error") != "pending_start":
            raise Refusal("START_ALREADY_ATTEMPTED")
        if self.action == "stop" and (info.get("state") != "running" or not info.get("start_witness")):
            raise Refusal("NO_RUNNING_WITNESS")
        consumed = self.ledger.handle("agent", self.agent, dict(self.bound, action="consume"))
        if consumed["state"] != "consumed" or consumed["operation_sha256"] != digest(self.raw):
            raise Refusal("NO_CONSENT")
        # После сбоя даже новый экземпляр Ledger не откроет тот же запуск.
        with closing(sqlite3.connect(self.database)) as db:
            db.execute("PRAGMA synchronous=FULL")
            with db:
                db.execute("BEGIN IMMEDIATE")
                db.execute("""CREATE TABLE IF NOT EXISTS spent(
                    action, job, txn, command_hash, grant_id UNIQUE, intent_hash,
                    PRIMARY KEY(action,job), UNIQUE(action,txn))""")
                if self.action == "stop" and not db.execute(
                    "SELECT 1 FROM spent WHERE action='start' AND job=? AND txn=? AND command_hash=?",
                    (self.job, self.txn, self.command_hash),
                ).fetchone():
                    raise Refusal("NO_START")
                try:
                    db.execute("INSERT INTO spent VALUES(?,?,?,?,?,?)",
                               (self.action, self.job, self.txn, self.command_hash,
                                consumed["request_id"], consumed["operation_sha256"]))
                except sqlite3.IntegrityError:
                    raise Refusal("ALREADY_SPENT") from None
        self.check(self.raw)
