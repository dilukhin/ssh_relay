#!/usr/bin/env python3
"""CLI-слой ssh_relay: короткие команды, long-job и наблюдаемые file transfer."""

from __future__ import annotations

__version__ = "0.20.0"

import argparse
import base64
import hashlib
import json
import os
import posixpath
import stat
import sys
import time
from pathlib import Path
from typing import Any

import ssh_relay_replay_cli as relay_replay_cli
import ssh_relay_core as _core
import ssh_relay_jobs as relay_jobs
import ssh_relay_verified_identity as verified_identity
import ssh_relay_sudo_jobs as sudo_jobs
import ssh_relay_session as relay_session
import ssh_relay_transfers as relay_transfers
from ssh_relay_core import *  # noqa: F403 — сохраняем публичный интерфейс прежнего модуля.
from ssh_relay_build import source_sha

_core.__version__ = __version__
relay_session.install(_core)
relay_transfers.install(_core)
relay_replay_cli.install(_core)
request_daemon = _core.request_daemon
remove_session_file = _core.remove_session_file
write_session = _core.write_session
stop_one_session = _core.stop_one_session


def parse_positive_float_seconds(value: str) -> float:
    try:
        seconds = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("время должно быть числом секунд") from exc
    if seconds <= 0:
        raise argparse.ArgumentTypeError("время должно быть положительным числом секунд")
    return seconds


def parse_nonnegative_float_seconds(value: str) -> float:
    try:
        seconds = float(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("время должно быть числом секунд") from exc
    if seconds < 0 or seconds > 60:
        raise argparse.ArgumentTypeError("время должно быть от 0 до 60 секунд")
    return seconds


def parse_tail_lines(value: str) -> int:
    try:
        lines = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("число строк должно быть целым") from exc
    if not 1 <= lines <= relay_jobs.MAX_TAIL_LINES:
        raise argparse.ArgumentTypeError(f"число строк должно быть от 1 до {relay_jobs.MAX_TAIL_LINES}")
    return lines


def parse_tail_bytes(value: str) -> int:
    size = parse_size_bytes(value)  # noqa: F405
    if size > relay_jobs.MAX_TAIL_BYTES:
        raise argparse.ArgumentTypeError(
            f"лимит tail не должен превышать {format_bytes(relay_jobs.MAX_TAIL_BYTES)}"  # noqa: F405
        )
    return size


def daemon(args: argparse.Namespace) -> int:
    """Запускает прежний daemon, сохраняя путь внешнего CLI для ``--detach``."""
    from ssh_relay_logging import install_daemon_timestamp_streams

    # Справка и ошибки argparse уже выведены до входа в обработчик.
    # Метки относятся только к диагностике запущенного daemon.
    install_daemon_timestamp_streams()
    original_file = _core.__file__
    _core.__file__ = __file__
    try:
        return int(_core.daemon(args))
    finally:
        _core.__file__ = original_file


def _job_context(args: argparse.Namespace, *, require_job: bool = True) -> tuple[dict[str, Any], str | None, float]:
    session_name = validate_session_name(args.name)  # noqa: F405
    job_name: str | None = None
    if require_job:
        try:
            job_name = relay_jobs.validate_job_name(args.job)
        except ValueError as exc:
            raise RelayError(str(exc)) from exc  # noqa: F405
    session = read_session(session_name)  # noqa: F405
    response_timeout = (
        int(session.get("command_timeout", DEFAULT_COMMAND_TIMEOUT))  # noqa: F405
        + int(session.get("reconnect_wait", DEFAULT_RECONNECT_WAIT))  # noqa: F405
        + 10
    )
    return session, job_name, response_timeout


def _run_job_control(
    session: dict[str, Any],
    remote_command: str,
    *,
    response_timeout: float,
) -> dict[str, Any]:
    return request_daemon(  # noqa: F405
        session,
        "exec",
        command=remote_command,
        risky=False,
        receipt_path=DEFAULT_RISKY_RECEIPT_PATH,  # noqa: F405
        response_timeout=response_timeout,
    )


def _service_error(result: dict[str, Any]) -> str | None:
    if not result.get("ok"):
        return str(result.get("protocol_error", "неизвестная ошибка"))
    code = int(result.get("exit_code", 1))
    stdout = str(result.get("stdout", ""))
    reason = relay_jobs.classify_job_command_failure(code, stdout)
    messages = {
        "job_not_found": "Job не найден.",
        "job_active_exists": "Активная задача с таким именем уже существует.",
        "job_unknown_existing": "Для этого имени найдено неполное состояние с неизвестным результатом; новый запуск запрещён.",
        "setsid_missing": "На удалённой машине не найден setsid.",
        "base64_missing": "На удалённой машине не найден base64.",
        "launcher_failed": "Не удалось подтвердить запуск detached job-runner.",
        "identity_mismatch": "Сохранённая идентичность процесса не подтверждена; остановка запрещена.",
        "still_running": "После SIGTERM задача продолжает работать; при необходимости повторите с --force.",
        "start_locked": "Одновременный запуск job с таким именем уже обрабатывается.",
        "log_unreadable": "Журнал job существует, но недоступен для чтения.",
        "log_read_failed": "Не удалось прочитать журнал job.",
    }
    if reason:
        return messages.get(reason, f"Служебная job-команда завершилась с ошибкой: {reason}.")
    if code != 0:
        stderr = str(result.get("stderr", "")).strip()
        return stderr or f"Служебная job-команда завершилась с кодом {code}."
    return None


def _status_from_control(result: dict[str, Any]) -> dict[str, Any]:
    error = _service_error(result)
    if error:
        raise RelayError(error)  # noqa: F405
    return relay_jobs.parse_job_status(str(result.get("stdout", "")))


def print_job_status(result: dict[str, Any]) -> None:
    print(f"Job: {result.get('job', '?')}")
    print(f"Состояние: {result.get('state', 'unknown')}")
    print(f"PID: {result.get('pid') if result.get('pid') is not None else '-'}")
    print(f"Время работы: {int(result.get('elapsed', 0) or 0)} с")
    print(f"Код завершения: {result.get('exit_code') if result.get('exit_code') is not None else '-'}")
    log_size = result.get("log_size")
    if isinstance(log_size, int) and log_size >= 0:
        print(f"Размер журнала: {format_bytes(log_size)}")  # noqa: F405
    else:
        print("Размер журнала: неизвестен")
    log_age = int(result.get("log_age", -1) if result.get("log_age") is not None else -1)
    print(f"Возраст журнала: {log_age} с" if log_age >= 0 else "Возраст журнала: -")


def windows_job_cmd(args: argparse.Namespace) -> int:
    import ssh_relay_windows_jobs as windows_jobs

    try:
        session, _, timeout = _job_context(args)
    except RelayError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    return windows_jobs.run(args, session, timeout, request_daemon, RelayError)


def job_start_cmd(args: argparse.Namespace) -> int:
    if getattr(args, "windows", False):
        return windows_job_cmd(args)
    try:
        session, job_name, response_timeout = _job_context(args)
        assert job_name is not None
        result = _run_job_control(
            session,
            relay_jobs.build_job_start_command(job_name, args.remote_command),
            response_timeout=response_timeout,
        )
    except DaemonUnavailableError as exc:  # noqa: F405
        print(str(exc), file=sys.stderr)
        print(
            "Результат job start неизвестен. Не повторяйте запуск автоматически; после восстановления relay "
            f"проверьте job status --name {args.name} --job {args.job} или job list.",
            file=sys.stderr,
        )
        return 1
    except (RelayError, ValueError) as exc:  # noqa: F405
        print(str(exc), file=sys.stderr)
        return 1

    if not result.get("ok"):
        message = str(result.get("protocol_error", "неизвестная ошибка"))
        print(f"Ошибка relay: {message}", file=sys.stderr)
        if "Результат операции неизвестен" in message:
            print(
                "Не повторяйте job start автоматически; после reconnect сначала проверьте job status/job list.",
                file=sys.stderr,
            )
        return 1
    error = _service_error(result)
    if error:
        print(f"Ошибка relay: {error}", file=sys.stderr)
        return 1
    print_job_status(relay_jobs.parse_job_status(str(result.get("stdout", ""))))
    print("Запуск механизма job подтверждён; это не подтверждение успешного завершения длительной команды.")
    return 0


def _job_status_request(session: dict[str, Any], job_name: str, response_timeout: float) -> dict[str, Any]:
    return _status_from_control(
        _run_job_control(
            session,
            relay_jobs.build_job_status_command(job_name),
            response_timeout=response_timeout,
        )
    )


def job_status_cmd(args: argparse.Namespace) -> int:
    if getattr(args, "windows", False):
        return windows_job_cmd(args)
    try:
        session, job_name, response_timeout = _job_context(args)
        assert job_name is not None
        status = _job_status_request(session, job_name, response_timeout)
    except (RelayError, ValueError) as exc:  # noqa: F405
        print(str(exc), file=sys.stderr)
        return 1
    print_job_status(status)
    return 0 if status.get("state") in {"running", "succeeded", "failed"} else 1


def job_tail_cmd(args: argparse.Namespace) -> int:
    if getattr(args, "windows", False):
        return windows_job_cmd(args)
    try:
        session, job_name, response_timeout = _job_context(args)
        assert job_name is not None
        result = _run_job_control(
            session,
            relay_jobs.build_job_tail_command(job_name, lines=args.lines, max_bytes=args.max_bytes),
            response_timeout=response_timeout,
        )
    except (RelayError, ValueError) as exc:  # noqa: F405
        print(str(exc), file=sys.stderr)
        return 1
    error = _service_error(result)
    if error:
        print(f"Ошибка relay: {error}", file=sys.stderr)
        return 1
    sys.stdout.write(str(result.get("stdout", "")))
    return 0


def job_wait_cmd(args: argparse.Namespace) -> int:
    if getattr(args, "windows", False):
        return windows_job_cmd(args)
    try:
        session, job_name, response_timeout = _job_context(args)
        assert job_name is not None
    except (RelayError, ValueError) as exc:  # noqa: F405
        print(str(exc), file=sys.stderr)
        return 1

    deadline = time.monotonic() + args.timeout
    last_status: dict[str, Any] = {"job": job_name, "state": "unknown"}
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            print_job_status(last_status)
            print(
                f"Локальный предел ожидания {args.timeout:g} с истёк; удалённая задача не остановлена.",
                file=sys.stderr,
            )
            return 124
        try:
            daemon_status = request_daemon(session, "status", response_timeout=min(5.0, remaining))  # noqa: F405
            if daemon_status.get("ssh_status", daemon_status.get("status")) != "connected":
                last_status = {"job": job_name, "state": "unknown"}
            else:
                last_status = _job_status_request(
                    session,
                    job_name,
                    min(response_timeout, max(1.0, remaining)),
                )
        except DaemonUnavailableError as exc:  # noqa: F405
            print(str(exc), file=sys.stderr)
            print(
                "Локальный wait прерван; это не означает завершение или ошибку удалённой задачи.",
                file=sys.stderr,
            )
            return 1
        except RelayError as exc:  # noqa: F405
            print(str(exc), file=sys.stderr)
            return 1

        state = last_status.get("state")
        if state == "succeeded":
            print_job_status(last_status)
            return 0
        if state == "failed":
            print_job_status(last_status)
            exit_code = last_status.get("exit_code")
            return int(exit_code) if isinstance(exit_code, int) and 1 <= exit_code <= 255 else 1
        time.sleep(min(args.poll_interval, max(0.0, deadline - time.monotonic())))


def job_stop_cmd(args: argparse.Namespace) -> int:
    if getattr(args, "windows", False):
        return windows_job_cmd(args)
    if getattr(args, "confirm_stop", None) is not None:
        print("--confirm-stop требует --windows.", file=sys.stderr)
        return 1
    try:
        session, job_name, response_timeout = _job_context(args)
        assert job_name is not None
        result = _run_job_control(
            session,
            relay_jobs.build_job_stop_command(
                job_name, force=bool(args.force),
                grace_seconds=relay_jobs.DEFAULT_STOP_GRACE if args.grace is None else float(args.grace),
            ),
            response_timeout=response_timeout,
        )
    except (RelayError, ValueError) as exc:  # noqa: F405
        print(str(exc), file=sys.stderr)
        return 1
    error = _service_error(result)
    if error:
        print(f"Ошибка relay: {error}", file=sys.stderr)
        return 1
    print_job_status(relay_jobs.parse_job_status(str(result.get("stdout", ""))))
    return 0


def job_list_cmd(args: argparse.Namespace) -> int:
    try:
        session, _, response_timeout = _job_context(args, require_job=False)
        result = _run_job_control(session, relay_jobs.build_job_list_command(), response_timeout=response_timeout)
    except (RelayError, ValueError) as exc:  # noqa: F405
        print(str(exc), file=sys.stderr)
        return 1
    error = _service_error(result)
    if error:
        print(f"Ошибка relay: {error}", file=sys.stderr)
        return 1
    items = relay_jobs.parse_job_list(str(result.get("stdout", "")))
    if not items:
        print("Управляемые длительные задачи не найдены.")
        return 0
    print("Job\tСостояние\tPID\tКод завершения")
    for item in items:
        print(
            f"{item.get('job', '?')}\t{item.get('state', 'unknown')}\t"
            f"{item.get('pid') if item.get('pid') is not None else '-'}\t"
            f"{item.get('exit_code') if item.get('exit_code') is not None else '-'}"
        )
    return 0


def _version_tuple(value: object) -> tuple[int, int, int]:
    text = str(value or "")
    parts = text.split(".")
    if len(parts) != 3 or any(not part.isdigit() for part in parts):
        return (0, 0, 0)
    return tuple(int(part) for part in parts)  # type: ignore[return-value]


def _require_transfer_daemon(session: dict[str, Any]) -> None:
    daemon_version = str(session.get("version", ""))
    if _version_tuple(daemon_version) < (0, 8, 0):
        raise RelayError(  # noqa: F405
            f"Активный daemon версии {daemon_version or '?'} не поддерживает протокол длительных передач 0.8. "
            "Остановите старую сессию и запустите daemon заново перед upload/download."
        )


def _transfer_remaining(started: float, total_timeout: float) -> float:
    remaining = total_timeout - (time.monotonic() - started)
    if remaining <= 0:
        raise RelayError(f"Превышен общий аварийный предел передачи: {total_timeout:g} с.")  # noqa: F405
    return remaining


class _UploadRejected(RelayError):
    """Помощник явно отказался публиковать файл до переименования."""


def _transfer_request(
    session: dict[str, Any],
    action: str,
    *,
    idle_timeout: float,
    remaining: float,
    final_upload: bool = False,
    **payload: Any,
) -> dict[str, Any]:
    response_timeout = max(1.0, min(idle_timeout, remaining)) + 2.0
    try:
        result = request_daemon(  # noqa: F405
            session,
            action,
            response_timeout=response_timeout,
            **payload,
        )
    except DaemonUnavailableError as exc:  # noqa: F405
        if final_upload:
            raise RelayError("Не получен ответ daemon на запрос финальной записи.") from exc
        raise RelayError(  # noqa: F405
            "Daemon не подтвердил прогресс текущего чанка в контрольный интервал. "
            "Результат чанка неизвестен; не повторяйте передачу вслепую, сначала проверьте частичный файл."
        ) from exc
    if not result.get("ok"):
        message = str(result.get("protocol_error", "неизвестная ошибка передачи"))
        if action == "upload" and result.get("upload_rejected") is True:
            raise _UploadRejected(message)
        raise RelayError(message)  # noqa: F405
    return result


def _transfer_backend(args, session):
    backend = args.backend or ("exec-stream" if args.windows else "auto")
    if args.resume and (not args.windows or backend != "exec-stream" or args.discard_partial):
        raise RelayError("--resume требует --windows и exec-stream без --discard-partial.")
    if args.windows and _version_tuple(session.get("version")) < (0, 19, 0):
        raise RelayError("Для --windows нужен daemon 0.19.0 или новее. Обновите и перезапустите daemon.")
    return backend


def _partial_size(path: Path) -> int:
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
            or getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):
        raise RelayError("Частичный файл должен быть обычным файлом без ссылок.")
    return info.st_size


def _prefix_hash(path: Path, size: int, *, deadline: float):
    def check_time():
        if time.monotonic() >= deadline:
            raise RelayError("Превышен общий аварийный предел передачи при проверке SHA-256.")

    check_time()
    checksum = hashlib.sha256()
    with path.open("rb") as stream:
        while size:
            check_time()
            block = stream.read(min(size, relay_transfers.TRANSFER_CHUNK_SIZE))
            if not block:
                raise RelayError("Файл короче проверяемой части.")
            checksum.update(block)
            size -= len(block)
    check_time()
    return checksum


def _download_envelope(
    local_path: Path,
    *,
    phase: str,
    idle_timeout: float,
    remaining: float,
    offset: int = 0,
    expected_size: int | None = None,
    expected_mtime: int | None = None,
    backend: str,
    windows: bool = False,
) -> str:
    return relay_transfers.encode_transfer_path(
        str(local_path),
        kind="download",
        phase=phase,
        backend=backend,
        windows=windows,
        idle_timeout=idle_timeout,
        remaining_timeout=remaining,
        offset=offset,
        expected_size=expected_size,
        expected_mtime=expected_mtime,
    )


def _download_target(local_path: str, remote_path: str, *, windows: bool, backend: str) -> Path:
    if not local_path:
        raise RelayError("Укажите локальный файл или папку.")
    target = Path(local_path).expanduser().resolve(strict=False)
    if target.is_dir() or os.path.basename(local_path) in ("", ".", ".."):
        if windows or backend == "sftp":
            remote_path = remote_path.replace("\\", "/")
        name = posixpath.basename(remote_path)
        if name in ("", ".", "..") or "\x00" in name:
            raise RelayError("Не удалось определить имя удалённого файла.")
        if os.name == "nt":
            from ssh_relay_windows_transfer import valid_filename
            if not valid_filename(name):
                raise RelayError("Имя файла недопустимо в Windows. Задайте локальное имя явно.")
        # Не разрешаем ссылку с подставленным именем за пределы выбранной папки.
        target = target / name
        if target.is_symlink() or getattr(target, "is_junction", lambda: False)():
            raise RelayError("В папке назначения обнаружена ссылка с именем файла.")
    if not target.name or target.is_dir():
        raise RelayError("Локальный путь указывает на каталог, а не на файл.")
    return target


def download_cmd(args: argparse.Namespace) -> int:
    partial: Path | None = None
    try:
        session_name = validate_session_name(args.name)  # noqa: F405
        session = read_session(session_name)  # noqa: F405
        _require_transfer_daemon(session)
        backend = _transfer_backend(args, session)
        current_daemon = _version_tuple(session.get("version")) >= (0, 15, 0)
        if not current_daemon:
            if backend == "exec-stream":
                raise RelayError("Для exec-stream нужен daemon 0.15.0 или новее. Обновите и перезапустите daemon.")
            backend = "sftp"
        total_timeout = float(session.get("download_timeout", DEFAULT_DOWNLOAD_TIMEOUT))  # noqa: F405
        idle_timeout = float(args.idle_timeout)

        def prepare_target(method):
            target = _download_target(args.local_path, args.remote_path, windows=args.windows, backend=method)
            if target.exists() and not args.overwrite:
                raise RelayError("Локальный файл уже существует. Укажите --overwrite для перезаписи.")  # noqa: F405
            if args.create_dirs:
                target.parent.mkdir(parents=True, exist_ok=True)
            elif not target.parent.is_dir():
                raise RelayError(  # noqa: F405
                    "Локальный каталог для сохранения не существует. Укажите --create-dirs или создайте его вручную."
                )

            return target, relay_transfers.local_partial_path(target)

        # При auto обратная косая черта может оказаться частью имени на Linux
        # или разделителем SFTP. Для --resume способ уже задан однозначно.
        defer_target = backend == "auto" and not args.windows and "\\" in args.remote_path
        if defer_target:
            target = Path(args.local_path)
            offset = 0
        else:
            target, partial = prepare_target(backend)
            offset = _partial_size(partial) if args.resume else 0
        started = time.monotonic()
        remaining = _transfer_remaining(started, total_timeout)
        probe = _transfer_request(
            session,
            "download",
            idle_timeout=idle_timeout,
            remaining=remaining,
            remote_path=args.remote_path,
            local_path=_download_envelope(
                target,
                offset=offset,
                phase="probe",
                backend=backend,
                windows=args.windows,
                idle_timeout=idle_timeout,
                remaining=remaining,
            ),
            overwrite=bool(args.overwrite),
            create_dirs=bool(args.create_dirs),
        )
        selected = probe.get("backend", "sftp")
        if selected not in ("sftp", "exec-stream") or (backend != "auto" and selected != backend):
            raise RelayError("Daemon подтвердил неожиданный способ скачивания.")
        download_connection = probe.get("download_connection")
        if current_daemon and (not isinstance(download_connection, str) or not download_connection):
            raise RelayError("Daemon не подтвердил SSH-соединение для скачивания. Перезапустите daemon.")
        backend = selected
        if defer_target:
            target, partial = prepare_target(backend)
        reason = " (сервер отклонил подсистему SFTP)" if probe.get("sftp_rejected") else ""
        print(f"Способ скачивания: {backend}{reason}", flush=True)
        total_size = int(probe.get("total_bytes", 0))
        remote_mtime = int(probe.get("remote_mtime", 0) or 0)
        windows_exec = args.windows and backend == "exec-stream"
        if args.resume:
            if offset > total_size:
                raise RelayError("Частичный файл длиннее удалённого файла.")
            prefix = _prefix_hash(partial, offset, deadline=started + total_timeout)
            if prefix.hexdigest() != probe.get("sha256"):
                raise RelayError("SHA-256 частичного файла не совпадает с началом удалённого файла.")
        elif partial.exists():
            partial_size = partial.stat().st_size
            if not args.discard_partial:
                raise RelayError(  # noqa: F405
                    f"Найден частичный локальный файл {partial} размером {partial_size} байт; "
                    f"удалённый файл сейчас имеет размер {total_size} байт. Автоматическое resume не поддерживается. "
                    "После проверки состояния используйте --discard-partial для явного перезапуска."
                )
            partial.unlink()

        reporter = relay_transfers.ProgressPrinter(started=started, initial_offset=offset)
        reporter.maybe_print(offset, total_size, force=True)
        with partial.open("r+b" if args.resume else "xb") as output:
            if args.resume:
                if _partial_size(partial) != offset:
                    raise RelayError("Частичный файл изменился перед докачкой.")
                output.seek(offset)
            while offset < total_size:
                remaining = _transfer_remaining(started, total_timeout)
                response = _transfer_request(
                    session,
                    "download",
                    idle_timeout=idle_timeout,
                    remaining=remaining,
                    remote_path=args.remote_path,
                    expected_download_connection=download_connection,
                    local_path=_download_envelope(
                        target,
                        phase="chunk",
                        backend=backend,
                        windows=args.windows,
                        idle_timeout=idle_timeout,
                        remaining=remaining,
                        offset=offset,
                        expected_size=total_size,
                        expected_mtime=remote_mtime,
                    ),
                    overwrite=bool(args.overwrite),
                    create_dirs=bool(args.create_dirs),
                )
                if response.get("download_connection") != download_connection:
                    raise RelayError("Daemon вернул блок с другой привязкой к SSH-соединению.")
                try:
                    chunk = base64.b64decode(str(response.get("chunk_b64", "")).encode("ascii"), validate=True)
                except (ValueError, UnicodeEncodeError) as exc:
                    raise RelayError("Получен повреждённый чанк скачивания.") from exc  # noqa: F405
                if not chunk:
                    raise RelayError("Получен пустой чанк до конца скачивания.")  # noqa: F405
                expected_after = offset + len(chunk)
                if int(response.get("transferred_bytes", -1)) != expected_after:
                    raise RelayError("Daemon вернул противоречивый счётчик скачанных байтов.")  # noqa: F405
                output.write(chunk)
                offset = expected_after
                reporter.maybe_print(offset, total_size)
            output.flush()
            os.fsync(output.fileno())

        if partial.stat().st_size != total_size:
            raise RelayError("Размер частичного локального файла не совпадает с размером удалённого файла.")  # noqa: F405

        # Перед публикацией локального результата повторно подтверждаем удалённый источник.
        remaining = _transfer_remaining(started, total_timeout)
        final_probe = _transfer_request(
            session,
            "download",
            idle_timeout=idle_timeout,
            remaining=remaining,
            remote_path=args.remote_path,
            expected_download_connection=download_connection,
            local_path=_download_envelope(
                target,
                offset=offset,
                phase="probe",
                backend=backend,
                windows=args.windows,
                idle_timeout=idle_timeout,
                remaining=remaining,
            ),
            overwrite=bool(args.overwrite),
            create_dirs=bool(args.create_dirs),
        )
        if final_probe.get("download_connection") != download_connection:
            raise RelayError("Daemon вернул итоговую проверку с другой привязкой к SSH-соединению.")
        if int(final_probe.get("total_bytes", -1)) != total_size:
            raise RelayError("Удалённый файл изменился перед финальной заменой: изменился размер.")  # noqa: F405
        final_mtime = int(final_probe.get("remote_mtime", 0) or 0)
        if (backend == "exec-stream" or remote_mtime) and final_mtime != remote_mtime:
            raise RelayError("Удалённый файл изменился перед финальной заменой: изменилось время модификации.")  # noqa: F405

        if windows_exec:
            if _partial_size(partial) != total_size:
                raise RelayError("Размер частичного файла изменился перед проверкой SHA-256.")
            checksum = _prefix_hash(partial, total_size, deadline=started + total_timeout)
            if checksum.hexdigest() != final_probe.get("sha256"):
                raise RelayError("Не совпадает SHA-256 скачанного файла. Назначение сохранено.")
            _transfer_remaining(started, total_timeout)
        if target.exists() and not args.overwrite:
            raise RelayError("Локальный файл появился во время скачивания. Финальная замена не выполнена.")  # noqa: F405
        relay_transfers.publish_download(partial, target, overwrite=args.overwrite)
        partial = None
        reporter.maybe_print(total_size, total_size, force=True)
        print(f"Скачано: {format_bytes(total_size)}")  # noqa: F405
        print(f"Удалённый файл: {probe.get('remote_path', args.remote_path)}")
        print(f"Локальный файл: {target}")
        return 0
    except (RelayError, OSError) as exc:  # noqa: F405
        print(f"Ошибка relay: {exc}", file=sys.stderr)
        if partial is not None and partial.exists():
            try:
                print(
                    f"Частичный локальный файл сохранён: {partial} ({partial.stat().st_size} байт).",
                    file=sys.stderr,
                )
            except OSError:
                pass
        return 1


def _upload_envelope(
    local_path: Path,
    *,
    phase: str,
    total_size: int,
    idle_timeout: float,
    remaining: float,
    offset: int = 0,
    discard_partial: bool = False,
    backend: str,
    windows: bool = False,
    detect_directory: bool = False,
    directory_id: str | None = None,
    resume: bool = False,
    sha256: str | None = None,
) -> str:
    return relay_transfers.encode_transfer_path(
        str(local_path),
        kind="upload",
        backend=backend,
        windows=windows,
        sha256=sha256,
        resume=resume,
        detect_directory=detect_directory,
        directory_id=directory_id,
        phase=phase,
        total_size=total_size,
        idle_timeout=idle_timeout,
        remaining_timeout=remaining,
        offset=offset,
        discard_partial=discard_partial,
    )


def _upload_child(folder: str, name: str, *, windows: bool, backend: str) -> str:
    if windows or backend == "sftp":
        folder = folder.replace("\\", "/")
    if name in ("", ".", "..") or ("\\" in name and (windows or backend != "exec-stream")):
        raise RelayError("Имя исходного файла неоднозначно. Задайте удалённое имя явно.")
    if windows:
        from ssh_relay_windows_transfer import valid_filename
        if not valid_filename(name):
            raise RelayError("Имя файла недопустимо в Windows. Задайте удалённое имя явно.")
    return posixpath.join(folder, name)


def upload_cmd(args: argparse.Namespace) -> int:
    remote_partial: str | None = None
    finish_pending = False
    remote_path = args.remote_path
    try:
        session_name = validate_session_name(args.name)  # noqa: F405
        session = read_session(session_name)  # noqa: F405
        _require_transfer_daemon(session)
        backend = _transfer_backend(args, session)
        current_daemon = _version_tuple(session.get("version")) >= (0, 17, 0)
        if not current_daemon:
            if backend == "exec-stream":
                raise RelayError("Для отправки через exec-stream нужен daemon 0.17.0 или новее. Перезапустите daemon.")
            backend = "sftp"
        source = Path(args.local_path).expanduser().resolve(strict=False)
        if not source.is_file():
            raise RelayError(f"Локальный файл не найден или не является обычным файлом: {source}")  # noqa: F405
        source_stat = source.stat()
        total_size = int(source_stat.st_size)
        max_size = int(session.get("upload_max_size", DEFAULT_UPLOAD_MAX_SIZE))  # noqa: F405
        if total_size > max_size:
            raise RelayError(  # noqa: F405
                f"Размер локального файла {format_bytes(total_size)} превышает лимит "  # noqa: F405
                f"{format_bytes(max_size)}. Перезапустите daemon с большим --upload-max-size, если это безопасно."  # noqa: F405
            )

        total_timeout = float(session.get("upload_timeout", DEFAULT_UPLOAD_TIMEOUT))  # noqa: F405
        idle_timeout = float(args.idle_timeout)
        started = time.monotonic()
        # Имя берём из аргумента, даже если исходный файл открыт по ссылке.
        source_name = Path(args.local_path).expanduser().name
        supports_folders = _version_tuple(session.get("version")) >= (0, 20, 0)
        update_message = "Для отправки в папку обновите daemon до 0.20.0 или новее и перезапустите его."

        def directory_syntax(path, method):
            if args.windows or method == "sftp":
                path = path.replace("\\", "/")
            return bool(path) and posixpath.basename(path) in ("", ".", "..")

        # Буквальный «\» внутри имени допустим только после выбора Linux exec.
        explicit_dir = directory_syntax(remote_path, backend)
        if explicit_dir and not supports_folders:
            raise RelayError(update_message)
        defer_name = explicit_dir and backend == "auto" and "\\" in source_name and not args.windows
        if explicit_dir and not defer_name:
            remote_path = _upload_child(remote_path, source_name, windows=args.windows, backend=backend)

        def probe_target(path, method, detect_directory, expected_connection=None, directory_id=None):
            remaining = _transfer_remaining(started, total_timeout)
            result = _transfer_request(
                session, "upload", idle_timeout=idle_timeout, remaining=remaining,
                expected_upload_connection=expected_connection,
                local_path=_upload_envelope(
                    source, phase="probe", backend=method, windows=args.windows,
                    detect_directory=detect_directory, directory_id=directory_id, total_size=total_size,
                    idle_timeout=idle_timeout, remaining=remaining,
                ),
                content_b64="", remote_path=path, overwrite=bool(args.overwrite),
                create_dirs=bool(args.create_dirs),
            )
            selected = result.get("backend", "sftp")
            if selected not in ("sftp", "exec-stream") or (method != "auto" and selected != method):
                raise RelayError("Daemon подтвердил неожиданный способ отправки.")
            connection = result.get("upload_connection")
            if current_daemon and (not isinstance(connection, str) or not connection):
                raise RelayError("Daemon не подтвердил SSH-соединение для отправки. Перезапустите daemon.")
            if expected_connection is not None and connection != expected_connection:
                raise RelayError("SSH-соединение изменилось при проверке папки.")
            if not detect_directory and result.get("target_is_directory"):
                raise RelayError("В папке назначения уже есть каталог с именем файла.")
            return result, selected, connection

        probe, backend, connection = probe_target(remote_path, backend, not explicit_dir or defer_name)
        reason = " (сервер отклонил подсистему SFTP)" if probe.get("sftp_rejected") else ""
        # Старый daemon мог снять завершающий разделитель SFTP и вернуть
        # успешный probe обычного файла. Такой ответ не разрешает запись.
        if probe.get("target_is_directory") or directory_syntax(remote_path, backend):
            if not supports_folders:
                raise RelayError(update_message)
            remote_path = _upload_child(remote_path, source_name, windows=args.windows, backend=backend)
            probe, backend, connection = probe_target(
                remote_path, backend, False, connection, probe.get("directory_id"))
        pin_directory = supports_folders and backend == "exec-stream" and not args.windows
        directory_id = probe.get("directory_id")
        if pin_directory and not directory_id:
            raise RelayError("Демон не подтвердил каталог назначения. Обновите и перезапустите его.")
        print(f"Способ отправки: {backend}{reason}", flush=True)
        checksum = hashlib.sha256() if backend == "exec-stream" else None
        remote_partial = str(probe.get("partial_path") or "") or None
        partial_size = probe.get("partial_size")
        if probe.get("target_exists") and not args.overwrite:
            raise RelayError("Удалённый файл уже существует. Укажите --overwrite для перезаписи.")  # noqa: F405
        offset = 0
        if args.resume:
            if type(partial_size) is not int or not 0 <= partial_size <= total_size:
                raise RelayError("Для докачки нужен частичный файл не длиннее исходного.")
            offset = partial_size
            checksum = _prefix_hash(source, offset, deadline=started + total_timeout)
        elif partial_size is not None and not args.discard_partial:
            raise RelayError(  # noqa: F405
                f"Найден частичный удалённый файл {remote_partial} размером {int(partial_size)} байт; "
                f"локальный файл сейчас имеет размер {total_size} байт. Автоматическое resume не поддерживается. "
                "После проверки состояния используйте --discard-partial для явного перезапуска."
            )

        remaining = _transfer_remaining(started, total_timeout)
        begin = _transfer_request(
            session,
            "upload",
            idle_timeout=idle_timeout,
            remaining=remaining,
            expected_upload_connection=connection,
            local_path=_upload_envelope(
                source,
                backend=backend,
                windows=args.windows,
                directory_id=directory_id,
                phase="begin",
                resume=args.resume,
                offset=offset,
                sha256=checksum.hexdigest() if args.resume else None,
                total_size=total_size,
                idle_timeout=idle_timeout,
                remaining=remaining,
                discard_partial=bool(args.discard_partial),
            ),
            content_b64="",
            remote_path=remote_path,
            overwrite=bool(args.overwrite),
            create_dirs=bool(args.create_dirs),
        )
        remote_partial = str(begin.get("partial_path") or remote_partial or "") or None
        if pin_directory:
            actual = begin.get("directory_id")
            if not actual or actual == "-" or directory_id not in ("-", actual):
                raise RelayError("Изменился каталог назначения.")
            directory_id = actual
        reporter = relay_transfers.ProgressPrinter(started=started, initial_offset=offset)
        if args.resume and begin.get("bytes_uploaded") != offset:
            raise RelayError("Daemon не подтвердил смещение докачки.")
        reporter.maybe_print(offset, total_size, force=True)
        with source.open("rb") as local_file:
            local_file.seek(offset)
            initial = os.fstat(local_file.fileno())
            if initial.st_size != source_stat.st_size or initial.st_mtime_ns != source_stat.st_mtime_ns:
                raise RelayError("Локальный файл изменился перед началом чтения; загрузка остановлена.")  # noqa: F405
            while offset < total_size:
                current = os.fstat(local_file.fileno())
                if current.st_size != initial.st_size or current.st_mtime_ns != initial.st_mtime_ns:
                    raise RelayError("Локальный файл изменился во время загрузки; финализация запрещена.")  # noqa: F405
                chunk = local_file.read(min(relay_transfers.TRANSFER_CHUNK_SIZE, total_size - offset))
                if not chunk:
                    raise RelayError("Локальный файл неожиданно закончился до объявленного размера.")  # noqa: F405
                remaining = _transfer_remaining(started, total_timeout)
                response = _transfer_request(
                    session,
                    "upload",
                    idle_timeout=idle_timeout,
                    remaining=remaining,
                    expected_upload_connection=connection,
                    local_path=_upload_envelope(
                        source,
                        backend=backend,
                        windows=args.windows,
                        directory_id=directory_id,
                        phase="chunk",
                        total_size=total_size,
                        idle_timeout=idle_timeout,
                        remaining=remaining,
                        offset=offset,
                    ),
                    content_b64=base64.b64encode(chunk).decode("ascii"),
                    remote_path=remote_path,
                    overwrite=bool(args.overwrite),
                    create_dirs=bool(args.create_dirs),
                )
                if checksum is not None:
                    checksum.update(chunk)
                expected_after = offset + len(chunk)
                if int(response.get("bytes_uploaded", -1)) != expected_after:
                    raise RelayError("Daemon не подтвердил ожидаемый размер частичного удалённого файла.")  # noqa: F405
                offset = expected_after
                reporter.maybe_print(offset, total_size)
            final_stat = os.fstat(local_file.fileno())
            if final_stat.st_size != initial.st_size or final_stat.st_mtime_ns != initial.st_mtime_ns:
                raise RelayError("Локальный файл изменился во время загрузки; финализация запрещена.")  # noqa: F405

        remaining = _transfer_remaining(started, total_timeout)
        # После отправки finish потеря любого из двух ответов (SSH или daemon)
        # не позволяет судить, было ли уже выполнено переименование.
        finish_pending = True
        finish = _transfer_request(
            session,
            "upload",
            final_upload=True,
            idle_timeout=idle_timeout,
            remaining=remaining,
            expected_upload_connection=connection,
            local_path=_upload_envelope(
                source,
                backend=backend,
                windows=args.windows,
                directory_id=directory_id,
                phase="finish",
                sha256=checksum.hexdigest() if checksum is not None else None,
                total_size=total_size,
                idle_timeout=idle_timeout,
                remaining=remaining,
                offset=offset,
            ),
            content_b64="",
            remote_path=remote_path,
            overwrite=bool(args.overwrite),
            create_dirs=bool(args.create_dirs),
        )
        if (type(finish.get("bytes_uploaded")) is not int or finish["bytes_uploaded"] != total_size
                or (current_daemon and finish.get("upload_connection") != connection)):
            raise RelayError("Daemon не подтвердил итоговый размер файла или исходное SSH-соединение.")  # noqa: F405
        finish_pending = False
        reporter.maybe_print(total_size, total_size, force=True)
        print(f"Загружено: {format_bytes(total_size)}")  # noqa: F405
        print(f"Локальный файл: {source}")
        print(f"Удалённый файл: {finish.get('remote_path', remote_path)}")
        return 0
    except KeyboardInterrupt:
        print("Клиент прерван по Ctrl+C.", file=sys.stderr)
        exit_code = 130
    except (RelayError, OSError) as exc:  # noqa: F405
        print(f"Ошибка relay: {exc}", file=sys.stderr)
        if isinstance(exc, _UploadRejected):
            finish_pending = False
        exit_code = 1

    if finish_pending:
        print("Результат финальной записи неизвестен. Замена файла могла состояться "
              "или ещё выполняется. Не повторяйте upload для проверки.", file=sys.stderr)
    if remote_partial or finish_pending:
        partial_name = remote_partial or ".ssh-relay.part"
        print(f"Без записи проверьте назначение {remote_path} и частичный файл {partial_name}. "
              "Сравните размеры и SHA-256 с исходным файлом или его соответствующей частью.",
              file=sys.stderr)
    return exit_code


def _top_level_subparsers(parser: argparse.ArgumentParser) -> argparse._SubParsersAction:
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            return action
    raise RuntimeError("В базовом parser не найдены подкоманды.")


def verified_status_cmd(args: argparse.Namespace) -> int:
    """Read-only machine preflight активного проверенного SSH-транспорта."""
    result: dict[str, Any] = {
        "schema_version": 1, "tool": "ssh_relay", "action": "preflight",
        "operation_status": "not_started", "verified_identity_schema_version": verified_identity.SCHEMA_VERSION,
        "verified_identity": None,
    }
    if args.all:
        result["error_code"] = "single_session_required"
    else:
        try:
            session = _core.read_session(_core.validate_session_name(args.name))
            status = _core.request_daemon(session, "status", response_timeout=5)
            observed = status.get("verified_identity")
            if (status.get("ok") and status.get("ssh_status") == "connected" and
                    status.get("version") == __version__ and source_sha() is not None and
                    status.get("verified_identity_schema_version") == verified_identity.SCHEMA_VERSION and
                    verified_identity.validate_expected(observed) and
                    observed["daemon_source_sha"] == source_sha()):
                result["operation_status"] = "succeeded"
                result["verified_identity"] = observed
                result["receipt_schema_version"] = status.get("receipt_schema_version")
                if "ssh_route" in status:
                    result["ssh_route"] = status["ssh_route"]
                    result["verified_intermediate_identity"] = status.get("verified_intermediate_identity")
            else:
                result["error_code"] = "verified_transport_unavailable"
        except _core.RelayError:
            result["error_code"] = "verified_transport_unavailable"
    print(json.dumps(result, ensure_ascii=False, separators=(",", ":")))
    return 0 if result["operation_status"] == "succeeded" else 10


def build_parser() -> argparse.ArgumentParser:
    parser = _core.build_parser()
    subparsers = _top_level_subparsers(parser)
    relay_replay_cli.extend_parser(_core, subparsers)
    sudo_jobs.add_parser(_core, subparsers)

    status_parser = subparsers.choices["status"]
    status_parser.add_argument("--json", action="store_true", help="Проверить SSH identity daemon в одном JSON.")
    original_status_handler = status_parser.get_default("handler")

    def status_dispatch(args: argparse.Namespace) -> int:
        if args.json:
            return verified_status_cmd(args)
        return int(original_status_handler(args))

    status_parser.set_defaults(handler=status_dispatch)

    # При --detach прежняя реализация повторно запускает внешний ssh_relay.py.
    subparsers.choices["daemon"].set_defaults(handler=daemon)

    download_parser = subparsers.choices["download"]
    for transfer_parser in (download_parser, subparsers.choices["upload"]):
        transfer_parser.add_argument("--windows", action="store_true",
                            help="Удалённая Windows с Python 3.12+. Без --backend используется exec-stream.")
        transfer_parser.add_argument("--resume", action="store_true",
                            help="Продолжить .ssh-relay.part после проверки SHA-256 (только --windows и exec-stream).")
    download_parser.add_argument(
        "--backend", choices=("auto", "sftp", "exec-stream"),
        help="Способ скачивания. auto выбирает exec-stream только при явном отказе подсистемы SFTP.",
    )
    download_parser.add_argument(
        "--idle-timeout",
        type=parse_positive_float_seconds,
        default=relay_transfers.DEFAULT_IDLE_TIMEOUT,
        help=(
            "Таймаут отсутствия подтверждённого прогресса одного чанка в секундах, "
            f"по умолчанию {relay_transfers.DEFAULT_IDLE_TIMEOUT:g}. Не заменяет --download-timeout daemon."
        ),
    )
    download_parser.add_argument(
        "--discard-partial",
        action="store_true",
        help="После проверки удалить существующий .ssh-relay.part и явно начать скачивание заново.",
    )
    download_parser.set_defaults(handler=download_cmd)

    upload_parser = subparsers.choices["upload"]
    upload_parser.add_argument(
        "--backend", choices=("auto", "sftp", "exec-stream"),
        help="Способ отправки. auto выбирает exec-stream только при явном отказе SFTP до записи.",
    )
    upload_parser.add_argument(
        "--idle-timeout",
        type=parse_positive_float_seconds,
        default=relay_transfers.DEFAULT_IDLE_TIMEOUT,
        help=(
            "Таймаут отсутствия подтверждённого прогресса одного чанка в секундах, "
            f"по умолчанию {relay_transfers.DEFAULT_IDLE_TIMEOUT:g}. Не заменяет --upload-timeout daemon."
        ),
    )
    upload_parser.add_argument(
        "--discard-partial",
        action="store_true",
        help="После проверки удалить существующий удалённый .ssh-relay.part и явно начать загрузку заново.",
    )
    upload_parser.set_defaults(handler=upload_cmd)

    job_parser = subparsers.add_parser("job", help="Управлять длительными неинтерактивными задачами.")
    job_subparsers = job_parser.add_subparsers(
        dest="job_command",
        required=True,
        parser_class=RussianArgumentParser,  # noqa: F405
    )

    start_parser = job_subparsers.add_parser("start", help="Запустить detached длительную задачу.")
    add_session_name_argument(start_parser)  # noqa: F405
    start_parser.add_argument("--job", required=True, help="Безопасное имя задачи.")
    start_parser.add_argument("remote_command", help="Команда Linux shell или имя программы из jobs.json при --windows.")
    start_parser.set_defaults(handler=job_start_cmd)

    status_parser = job_subparsers.add_parser("status", help="Показать сохранённое состояние длительной задачи.")
    add_session_name_argument(status_parser)  # noqa: F405
    status_parser.add_argument("--job", required=True, help="Имя длительной задачи.")
    status_parser.set_defaults(handler=job_status_cmd)

    tail_parser = job_subparsers.add_parser("tail", help="Показать ограниченный хвост журнала длительной задачи.")
    add_session_name_argument(tail_parser)  # noqa: F405
    tail_parser.add_argument("--job", required=True, help="Имя длительной задачи.")
    tail_parser.add_argument(
        "--lines",
        type=parse_tail_lines,
        default=relay_jobs.DEFAULT_TAIL_LINES,
        help=f"Число последних строк, по умолчанию {relay_jobs.DEFAULT_TAIL_LINES}, максимум {relay_jobs.MAX_TAIL_LINES}.",
    )
    tail_parser.add_argument(
        "--bytes",
        dest="max_bytes",
        type=parse_tail_bytes,
        default=relay_jobs.DEFAULT_TAIL_BYTES,
        help=f"Лимит прочитанных байт, по умолчанию {format_bytes(relay_jobs.DEFAULT_TAIL_BYTES)}, максимум {format_bytes(relay_jobs.MAX_TAIL_BYTES)}.",  # noqa: F405
    )
    tail_parser.set_defaults(handler=job_tail_cmd)

    wait_parser = job_subparsers.add_parser("wait", help="Локально опрашивать состояние до завершения или timeout.")
    add_session_name_argument(wait_parser)  # noqa: F405
    wait_parser.add_argument("--job", required=True, help="Имя длительной задачи.")
    wait_parser.add_argument(
        "--poll-interval",
        type=parse_positive_float_seconds,
        default=relay_jobs.DEFAULT_WAIT_POLL_INTERVAL,
        help=f"Интервал опроса в секундах, по умолчанию {relay_jobs.DEFAULT_WAIT_POLL_INTERVAL:g}.",
    )
    wait_parser.add_argument(
        "--timeout",
        type=parse_positive_float_seconds,
        default=relay_jobs.DEFAULT_WAIT_TIMEOUT,
        help=f"Локальный предел ожидания, по умолчанию {relay_jobs.DEFAULT_WAIT_TIMEOUT:g} с; job не останавливает.",
    )
    wait_parser.set_defaults(handler=job_wait_cmd)

    stop_parser = job_subparsers.add_parser("stop", help="Безопасно остановить задачу по сохранённой идентичности.")
    add_session_name_argument(stop_parser)  # noqa: F405
    stop_parser.add_argument("--job", required=True, help="Имя длительной задачи.")
    stop_parser.add_argument(
        "--grace",
        type=parse_nonnegative_float_seconds,
        default=None,
        help=f"Ожидание после SIGTERM, по умолчанию {relay_jobs.DEFAULT_STOP_GRACE:g} с, максимум 60.",
    )
    stop_parser.add_argument(
        "--force",
        action="store_true",
        help="После неуспешного SIGTERM выполнить отдельную ступень SIGKILL.",
    )
    stop_parser.add_argument("--confirm-stop", help="Windows: подтвердить остановку по полю instance.")
    for command in (start_parser, status_parser, tail_parser, wait_parser, stop_parser):
        command.add_argument("--windows", action="store_true", help="Использовать настроенный исполнитель Windows.")
    stop_parser.set_defaults(handler=job_stop_cmd)

    list_parser = job_subparsers.add_parser("list", help="Показать длительные задачи выбранной relay-сессии.")
    add_session_name_argument(list_parser)  # noqa: F405
    list_parser.set_defaults(handler=job_list_cmd)
    return parser


def main() -> int:
    args = build_parser().parse_args()
    return int(args.handler(args))


if __name__ == "__main__":
    sys.exit(main())
