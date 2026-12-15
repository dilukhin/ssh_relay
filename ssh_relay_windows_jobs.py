"""Клиент Windows job. Все операции идут через уже проверенную сессию relay."""

from __future__ import annotations

import base64
import json
import math
import re
import sys
import time

import ssh_relay_verified_identity as identity
from ssh_relay_windows_worker import ACTIVE, NAME, VERSION, digest

ERRORS = {
    "owner": "Не совпадают владелец, адрес, пользователь или ключ SSH.",
    "exists": "Имя уже занято. Проверьте job status --windows.",
    "offline": "Исполнитель Windows не запущен или не отвечает.",
    "recipe": "Программа отсутствует в списке владельца.",
    "changed": "После проверки изменились исполнитель или команда.",
    "absent": "Запись не найдена. Это не доказывает, что запуска не было.",
    "mismatch": "Отмена отклонена. Проверьте состояние и идентификатор экземпляра.",
}


def target_id(observed):
    return digest({key: observed[key] for key in ("remote_host", "remote_port", "remote_user",
                                                 "host_key_algorithm", "remote_host_key_sha256")})


def exchange(request, session, expected, message, timeout):
    encoded = json.dumps(message).encode("ascii").hex()
    result = request(session, "exec", command=r".\ssh_relay_jobs\job.cmd " + encoded,
                     risky=False, expected_verified_identity=expected, response_timeout=timeout)
    if (not result.get("ok") or result.get("exit_code") != 0
            or not identity.matches(expected, result.get("verified_identity"))):
        raise ValueError("Проверьте соединение, установку и запуск исполнителя Windows.")
    response = json.loads(result["stdout"])
    if not isinstance(response, dict) or response.get("version") != VERSION:
        raise ValueError("Несовместимый ответ исполнителя Windows.")
    return response


def validate_reply(reply, message):
    fields = {"version", "name", "target", "sid", "recipe", "command_sha256", "instance", "state", "exit_code"}
    if message["op"] == "tail":
        fields.add("tail")
    if message["op"] == "stop":
        fields.add("cancel_requested")
    if (set(reply) != fields or reply["name"] != message["name"] or reply["target"] != message["target"]
            or not re.fullmatch("[0-9a-f]{32}", reply["instance"])
            or not re.fullmatch("[0-9a-f]{64}", reply["command_sha256"])
            or not NAME.fullmatch(reply["recipe"])
            or not re.fullmatch(r"S-1-5-21-(?:\d+-){3}\d+", reply["sid"])
            or reply["state"] not in (*ACTIVE, "not_started", "completed", "unknown", "stopped")
            or (reply["state"] in ("completed", "stopped") and type(reply["exit_code"]) is not int)
            or (reply["state"] not in ("completed", "stopped") and reply["exit_code"] is not None)
            or (message["op"] == "start" and (reply["state"] != "queued" or
                                              any(reply[k] != message[k] for k in ("recipe", "command_sha256"))))
            or (message["op"] == "stop" and (reply["instance"] != message["instance"]
                                             or reply.get("cancel_requested") is not True))):
        raise ValueError("Исполнитель не подтвердил идентичность или состояние задания.")


def run(args, session, timeout, request, relay_error):
    action = args.job_command
    pending = False
    deadline = None
    target = None
    instance = None
    try:
        if not NAME.fullmatch(args.job):
            raise ValueError("Имя Windows должно начинаться с латинской буквы, цифры или подчёркивания.")
        fields = {}
        if action == "start":
            if not NAME.fullmatch(args.remote_command):
                raise ValueError("Укажите имя разрешённой программы из jobs.json, без аргументов.")
            fields["recipe"] = args.remote_command
        if action == "stop":
            if args.force or args.grace is not None or not re.fullmatch("[0-9a-f]{32}", args.confirm_stop or ""):
                raise ValueError("Для Windows укажите --confirm-stop с полем instance без --force и --grace.")
            fields["instance"] = args.confirm_stop
        if action == "tail":
            fields.update(size=args.max_bytes, lines=args.lines)
        if action == "wait":
            if not math.isfinite(args.timeout) or not math.isfinite(args.poll_interval):
                raise ValueError("Требуется конечное время ожидания.")
            deadline = time.monotonic() + args.timeout

        def budget():
            return timeout if deadline is None else min(timeout, max(0.001, deadline - time.monotonic()))

        while True:
            if deadline is not None and time.monotonic() >= deadline:
                break
            try:
                status = request(session, "status", response_timeout=min(5, budget()))
                observed = status.get("verified_identity")
                if not identity.validate_expected(observed):
                    if status.get("ssh_status") == "reconnecting":
                        raise relay_error("Восстанавливается SSH-соединение.")
                    raise ValueError("Нет проверенного соединения или SHA сборки daemon.")
                target = target or target_id(observed)
                if target != target_id(observed):
                    raise ValueError("Во время ожидания изменилась SSH-цель.")
                msg = dict(version=VERSION, target=target, name=args.job,
                           op="status" if action == "wait" else action, **fields)
                if action == "start":
                    probe = exchange(request, session, observed, dict(msg, op="probe"), budget())
                    if "error" in probe:
                        raise ValueError(ERRORS[probe["error"]])
                    if (not re.fullmatch("[a-f0-9]{32}", probe["epoch"])
                            or not re.fullmatch("[a-f0-9]{64}", probe["command_sha256"])):
                        raise ValueError("Не удалось проверить команду исполнителя.")
                    msg.update(epoch=probe["epoch"], command_sha256=probe["command_sha256"])
                pending = action in ("start", "stop")
                reply = exchange(request, session, observed, msg, budget())
                if set(reply) == {"version", "error"} and reply["error"] in ERRORS:
                    pending = False
                    raise ValueError(ERRORS[reply["error"]])
                validate_reply(reply, msg)
                pending = False
                instance = instance or reply["instance"]
                if instance != reply["instance"]:
                    raise ValueError("Во время ожидания изменился экземпляр задания.")
                state = reply["state"]
                if action == "tail":
                    data = base64.b64decode(reply["tail"], validate=True)
                    if len(data) > args.max_bytes:
                        raise ValueError("Ответ превышает лимит журнала.")
                    sys.stdout.write(data.decode("utf-8", "replace"))
                    return 0
                if deadline is None or state not in ACTIVE:
                    print(json.dumps(reply, ensure_ascii=True))
                    if action == "stop":
                        return 0
                    if action == "wait" and state == "completed":
                        code = reply["exit_code"]
                        return code if 0 <= code <= 255 else 1
                    return int(state in ("not_started", "unknown") or (action == "wait" and state == "stopped"))
            except relay_error:
                if deadline is None:
                    raise
            time.sleep(min(args.poll_interval, max(0, deadline - time.monotonic())))
        print("Истёк локальный срок ожидания. Запрос остановки не отправлялся.", file=sys.stderr)
        return 124
    except (ValueError, KeyError, TypeError, relay_error) as exc:
        if pending:
            print("unknown. Не повторяйте запрос автоматически. Проверьте job status --windows.", file=sys.stderr)
        elif action == "start":
            print("not_started. Новый запрос запуска не принят.", file=sys.stderr)
        print(str(exc) if isinstance(exc, (ValueError, relay_error)) else "Неверный ответ исполнителя.",
              file=sys.stderr)
        return 1
