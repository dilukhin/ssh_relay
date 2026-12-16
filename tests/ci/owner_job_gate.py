"""Испытательный допуск #52. Модель без сети и отдельный опыт на одноразовой Ubuntu."""

from contextlib import closing
import hashlib
import json
from pathlib import Path
import sqlite3
import time

from approval_owner import Ledger, Refusal, canonical
from agent_safe.adapters import ssh_relay_sudo_job as adapter

import ssh_relay_verified_identity as identity


def digest(data):
    return hashlib.sha256(data).hexdigest()


class Dispatch:
    """Сверяет фактический вызов адаптера после записи журнала, до отправки."""

    def __init__(self, *, owner_uid, agent_uid, host_id, relay, journal, pin, current,
                 job_id, transaction_id, command, action, expected_state_json, verify_remote_command,
                 recovery_plan, deny=(), clock=None):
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
        self.clock = clock or time.monotonic
        self.deadline = self.clock() + 60
        self.plan = dict(expected_state=adapter.parse_expected_state(expected_state_json).to_dict(),
                         verify_command_sha256=digest(verify_remote_command.encode()),
                         recovery_plan_sha256=digest(recovery_plan.encode()))
        self.instance = self._instance(self._previous()) if action == "stop" else None
        self.policy = self.revision()
        operation = dict(
            schema=1, action="sudo_job." + action, job_id=job_id, transaction_id=transaction_id,
            command=command, command_sha256=self.command_hash, argv=self.argv,
            executable=self.argv[0], cwd=str(journal.root), execution_host_id=host_id,
            policy_revision=self.policy, ssh_identity={k: v for k, v in self.expected.items()
                if k not in ("schema_version", "trusted_known_hosts", "daemon_source_sha")},
        )
        # Стандартная проверка #47 остаётся обязательной. Дополнительные поля
        # создаёт стенд владельца, агент не передаёт их через propose.
        def prepare(proposal):
            base = json.loads(canonical(proposal))
            base["review"] = dict(**self.plan, start_instance=self.instance,
                                  interpreter_sha256=digest(self.binary.read_bytes()),
                                  cli_sha256=digest(self.cli.read_bytes()),
                                  daemon_source_sha=self.expected["daemon_source_sha"],
                                  trusted_known_hosts=self.expected["trusted_known_hosts"],
                                  deadline_monotonic=self.deadline)
            return self._encode(base)

        self.raw = prepare(operation)
        if self.policy != self.revision():
            raise Refusal("CONTEXT_CHANGED")
        self.ledger = Ledger(owner_uid, [agent_uid], self.policy, host_id, blocked_hashes=deny,
                             canonicalizer=prepare, consume_check=self.check, clock=self.clock)
        proposal = self.ledger.handle("agent", self.agent, {"action": "propose", "operation": operation})
        self.bound = {k: proposal[k] for k in ("request_id", "operation_sha256")}

    @staticmethod
    def _encode(value):
        return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
                          allow_nan=False).encode("utf-8")

    def _previous(self):
        return adapter._previous(self.journal, self.txn, self.job, self.command_hash)

    def _instance(self, record):
        meta = record["metadata"]
        info = meta["sudo_job"]
        witness = info.get("start_witness")
        if (info.get("state") != "running" or info.get("contract_error") is not None
                or type(witness) is not dict or info.get("stop_requested")
                or meta.get("known_start_witness", witness) != witness):
            raise Refusal("NO_RUNNING_WITNESS")
        # Адаптер #37 сохраняет сокращённую запись без версии исходного свидетельства.
        full = {"schema_version": 1, **witness}
        if type(full["schema_version"]) is not int or full["schema_version"] != 1 or not adapter._witness_valid(
            full, phase="start", job_id=self.job, transaction_id=self.txn,
            command_hash=self.command_hash, target=adapter._target(self.expected),
        ):
            raise Refusal("INVALID_START_WITNESS")
        return {key: full[key] for key in ("boot_id", "unit", "invocation_id", "witness_sha256")}

    def _check_record(self):
        if not self.journal.is_blocked():
            raise Refusal("NO_PENDING")
        pending = json.loads(self.journal.block_path.read_text(encoding="utf-8"))
        if pending.get("pending_txn_id") != self.txn:
            raise Refusal("WRONG_PENDING")
        record = self._previous()
        info = record["metadata"]["sudo_job"]
        actual = dict(expected_state=record.get("expected_state"),
                      verify_command_sha256=record["command"].get("verify_command_sha256"),
                      recovery_plan_sha256=record["undo"].get("recovery_plan_sha256"))
        review = json.loads(self.raw)["review"]
        if (self._encode(actual) != self._encode({k: review[k] for k in actual})
                or record["metadata"].get("original_target") != adapter._target(self.expected)):
            raise Refusal("PLAN_CHANGED")
        if self.action == "start" and info.get("contract_error") != "pending_start":
            raise Refusal("START_ALREADY_ATTEMPTED")
        if self.action == "stop" and self._instance(record) != review["start_instance"]:
            raise Refusal("INSTANCE_CHANGED")

    def revision(self):
        # Стандартный профиль Ledger не содержит SHA исходников daemon.
        return digest(json.dumps(["ci-52-v2", self.expected, digest(self.binary.read_bytes()),
                                  digest(self.cli.read_bytes())], sort_keys=True).encode())

    def check(self, raw):
        self._check_record()
        view = json.loads(raw)["review"]
        if (raw != self.raw or self.policy != self.revision()
                or view["interpreter_sha256"] != digest(self.binary.read_bytes())
                or view["cli_sha256"] != digest(self.cli.read_bytes())
                or not identity.matches(self.expected, adapter._read_identity(self.pin))
                or not identity.matches(self.expected, self.current())):
            raise Refusal("CONTEXT_CHANGED")

    def review(self, uid):
        return self.ledger.handle("decision", uid, dict(self.bound, action="inspect"))["operation"]

    def decide(self, uid, decision):
        return self.ledger.handle("decision", uid, dict(self.bound, action="decide", decision=decision))

    def reserve(self, argv, cwd):
        actual = json.loads(self.raw)
        if argv != actual["argv"] or str(cwd) != actual["cwd"] or not self.journal.is_blocked():
            raise Refusal("DISPATCH_CHANGED")
        if self.clock() >= actual["review"]["deadline_monotonic"]:
            raise Refusal("REQUEST_EXPIRED")
        self._check_record()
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
        # Ожидание SQLite и заключительная проверка входят в те же 60 секунд.
        # Поздний отказ оставляет spent, возобновление возможно только чтением.
        if self.clock() >= json.loads(self.raw)["review"]["deadline_monotonic"]:
            raise Refusal("REQUEST_EXPIRED")
