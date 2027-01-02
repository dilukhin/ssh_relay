"""Неактивный контракт коротких привилегированных проверок, задача #58.

Подготовленное намерение — данные для защищённого владельца, НЕ разрешение.
В модуле нет исполнителя, выдачи грантов, SSH, shell или хранения вывода.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
import uuid
from dataclasses import dataclass
from types import MappingProxyType

import ssh_relay_verified_identity as identity


PROFILE = "ssh-relay-sudo-inspect-intent/v1"
MAX_LIFETIME_MS = 60_000
_SHA256 = re.compile(r"[0-9a-f]{64}\Z")
_SESSION = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}\Z")


@dataclass(frozen=True)
class ProbeSpec:
    """Кандидат точной команды; наличие записи не даёт права её запускать."""

    probe_id: str
    argv: tuple[str, ...]
    timeout_seconds: int = 10
    max_output_bytes: int = 262_144


PROBES = MappingProxyType({
    spec.probe_id: spec for spec in (
        ProbeSpec("nft_summary", ("/usr/sbin/nft", "--json", "list", "ruleset")),
        ProbeSpec("iptables_v4_summary", ("/usr/sbin/iptables-save",)),
        ProbeSpec("iptables_v6_summary", ("/usr/sbin/ip6tables-save",)),
        ProbeSpec("ufw_summary", ("/usr/sbin/ufw", "status", "verbose")),
        ProbeSpec("ss_listeners_summary", ("/usr/bin/ss", "-H", "-lntup")),
    )
})


@dataclass(frozen=True)
class PreparedInspectIntent:
    """Неизменяемые канонические байты без ссылок на входные словари."""

    canonical_bytes: bytes

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.canonical_bytes).hexdigest()


def prepare_intent(
    *, probe_id: str, session: str, expected_identity: dict,
    transport_source_sha: str, transport_executable_sha256: str,
    transaction_id: str, deadline_unix_ms: int, now_unix_ms: int,
) -> PreparedInspectIntent:
    """Проверяет форму намерения; доверенность фактов обязан доказать владелец.

Время, SSH pins и identity исполняемого файла должны приобретаться доверенной
стороной. Вызов этой функции агентом не создаёт согласия или права исполнения.
"""
    if not isinstance(probe_id, str) or probe_id not in PROBES:
        raise ValueError("Проверка отсутствует в закрытом каталоге.")
    if not isinstance(session, str) or not _SESSION.fullmatch(session):
        raise ValueError("Некорректное точное имя relay-сессии.")
    if type(expected_identity) is not dict:
        raise ValueError("Требуется полная проверенная SSH identity.")
    pinned = expected_identity.copy()
    if not identity.validate_expected(pinned):
        raise ValueError("Требуется полная проверенная SSH identity.")
    if not isinstance(transport_source_sha, str) or not identity.SOURCE_SHA.fullmatch(transport_source_sha):
        raise ValueError("Требуется полный SHA исходников транспорта.")
    if transport_source_sha != pinned["daemon_source_sha"]:
        raise ValueError("Исходники клиента и daemon должны совпадать.")
    if not isinstance(transport_executable_sha256, str) or not _SHA256.fullmatch(transport_executable_sha256):
        raise ValueError("Требуется SHA-256 исполняемого транспорта.")
    try:
        if not isinstance(transaction_id, str) or str(uuid.UUID(transaction_id)) != transaction_id:
            raise ValueError
    except (ValueError, AttributeError):
        raise ValueError("Требуется канонический UUID транзакции.") from None
    if (type(now_unix_ms) is not int or type(deadline_unix_ms) is not int
            or now_unix_ms < 0 or not 0 < deadline_unix_ms - now_unix_ms <= MAX_LIFETIME_MS):
        raise ValueError("Срок намерения должен быть положительным и не превышать 60 секунд.")

    probe = PROBES[probe_id]
    operation = {
        "profile": PROFILE, "probe_id": probe_id,
        "execution_spec": {
            "argv": probe.argv, "environment": {"LC_ALL": "C"},
            "stdin": "closed", "timeout_seconds": probe.timeout_seconds,
            "max_output_bytes": probe.max_output_bytes,
            "normalizer_profile": "ssh-relay-inspect-summary/v1",
        },
        "session": session, "expected_identity": pinned,
        "transport_source_sha": transport_source_sha,
        "transport_executable_sha256": transport_executable_sha256,
        "transaction_id": transaction_id, "deadline_unix_ms": deadline_unix_ms,
    }
    return PreparedInspectIntent(json.dumps(
        operation, sort_keys=True, ensure_ascii=False, separators=(",", ":"),
    ).encode("utf-8"))


def blocked_result() -> dict:
    """Безусловный отказ до исполнения, без отражения недоверенного payload.

Не принимает grant/approved/trusted и не имеет пути к старому sudo-exec.
Будущий исполнитель требует отдельного review и реализации #57.
"""
    return {
        "ok": True, "action": "sudo_inspect", "schema_version": 1,
        "operation_status": "not_started", "command_status": "not_started",
        "command_started": False, "request_not_started": True,
        "command_exit_code": None, "receipt_status": "not_requested",
        "replay_status": "disabled", "error_code": "sudo_inspect_not_implemented",
    }


def _unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError
    return result


def _finite_number(text):
    number = float(text)
    if not math.isfinite(number):
        raise ValueError
    return number


_CHAIN = r"[A-Za-z0-9_][A-Za-z0-9_.:+-]*"
_DECLARATION = re.compile(rf":({_CHAIN}) (ACCEPT|DROP|-) \[[0-9]+:[0-9]+\]")
_APPEND = re.compile(rf"-A ({_CHAIN})(?: (.+))?")


def _count_tables(data: str) -> dict:
    """Считаем объявления и ссылки внутри таблицы. Смысл условий правила не выводим."""
    tables = set()
    chains = None
    rules = 0
    for line in data.replace("\r\n", "\n").split("\n"):
        if not line:
            continue
        if not line.isprintable():
            raise ValueError
        if line.startswith("#"):
            continue
        if chains is None:
            if not re.fullmatch(r"\*[A-Za-z0-9_]+", line) or line in tables:
                raise ValueError
            tables.add(line)
            chains = set()
            appending = False
        elif line == "COMMIT":
            chains = None
        elif not appending and (decl := _DECLARATION.fullmatch(line)):
            name = decl[1]
            if name in chains:
                raise ValueError
            chains.add(name)
        elif (rule := _APPEND.fullmatch(line)) and rule[1] in chains:
            appending = True
            if rule[2] is not None:
                _check_tail(rule[2], chains)
            rules += 1
        else:
            raise ValueError
    if chains is not None or not tables:
        raise ValueError
    return {"tables": len(tables), "rules": rules}


def _check_tail(tail: str, chains: set[str]) -> None:
    """Узкое подмножество вывода без кавычек, инверсии и расширений целей."""
    fields = tail.split(" ")
    if len(fields) % 2:
        raise ValueError
    for i in range(0, len(fields), 2):
        option, value = fields[i:i + 2]
        if option in ("-j", "-g"):
            if i + 2 != len(fields):
                raise ValueError
            if value not in chains and not (option == "-j" and value in {"ACCEPT", "DROP", "RETURN"}):
                raise ValueError
        elif option in ("-i", "-o", "-p", "-m", "-s", "-d", "--sport", "--dport", "--ctstate", "--state"):
            if not re.fullmatch(r"[a-zA-Z0-9_:.+][a-zA-Z0-9_./,:+-]*", value):
                raise ValueError
        else:
            raise ValueError


def _aggregate(probe_id: str, data: str) -> dict:
    """Выводим только счётчики или признак активности, без строк из источника."""
    if not data.strip() or "\0" in data:
        raise ValueError
    if probe_id == "nft_summary":
        obj = json.loads(data, object_pairs_hook=_unique, parse_constant=_finite_number,
                         parse_float=_finite_number)
        if type(obj) is not dict or set(obj) != {"nftables"} or type(obj["nftables"]) is not list:
            raise ValueError
        counts = {"table": 0, "chain": 0, "rule": 0}
        for item in obj["nftables"]:
            if type(item) is not dict or len(item) != 1:
                raise ValueError
            kind, record = next(iter(item.items()))
            if type(record) is not dict or not record:
                raise ValueError
            if kind in counts:
                counts[kind] += 1
            elif kind not in {"metainfo", "set", "map", "element", "counter", "flowtable", "quota"}:
                raise ValueError
        return counts
    if probe_id in ("iptables_v4_summary", "iptables_v6_summary"):
        return _count_tables(data)
    lines = data.splitlines()
    if probe_id == "ufw_summary":
        statuses = [line for line in lines if line.startswith("Status:")]
        if statuses not in (["Status: active"], ["Status: inactive"]) or statuses[0] != lines[0]:
            raise ValueError
        return {"active": lines[0] == "Status: active"}
    if probe_id == "ss_listeners_summary":
        counts = {"tcp": 0, "udp": 0}
        for line in lines:
            fields = line.split(None, 6)
            if (len(fields) < 6 or fields[:2] not in (["tcp", "LISTEN"], ["udp", "UNCONN"])
                    or not fields[2].isdecimal() or not fields[3].isdecimal()):
                raise ValueError
            counts[fields[0]] += 1
        return counts
    raise ValueError


def summarize(probe_id, *, stdout, stderr, exit_code, elapsed_ms, complete, accounted):
    """Автономный разбор результата. Не вызывается из daemon и не выдаёт разрешений."""
    unknown = {"operation_status": "unknown", "policy": "UNKNOWN"}
    if (type(probe_id) is not str or probe_id not in PROBES or complete is not True
            or type(stdout) is not bytes or type(stderr) is not bytes
            or type(exit_code) is not int or exit_code != 0
            or type(elapsed_ms) is not int or type(accounted) is not bool):
        return unknown
    spec = PROBES[probe_id]
    if (not 0 <= elapsed_ms < spec.timeout_seconds * 1000
            or len(stdout) + len(stderr) > spec.max_output_bytes or stderr):
        return unknown
    try:
        summary = _aggregate(probe_id, stdout.decode("utf-8"))
    except (ValueError, RecursionError, TypeError):
        return unknown
    if not accounted:
        return {**unknown, "operation_status": "partial_success"}
    return {**unknown, "operation_status": "succeeded", "summary": summary}
