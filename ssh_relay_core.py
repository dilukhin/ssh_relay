#!/usr/bin/env python3
"""
ssh_relay.py — локальный SSH-relay для выполнения неинтерактивных команд.

Примеры:
  py ssh_relay.py daemon --host 198.51.100.42 --user donpedro
  py ssh_relay.py daemon --host 198.51.100.42 --user donpedro -i ~/.ssh/id_ed25519
  py ssh_relay.py exec "hostname"
  py ssh_relay.py download /tmp/result.txt ./result.txt
  py ssh_relay.py upload ./config.json /tmp/config.json
  py ssh_relay.py status
  py ssh_relay.py stop
"""

__version__ = "0.6.0"

import argparse
import sqlite3
import ssh_relay_route as relay_route
from ssh_relay_peer_routes import PeerRoutes, OfferUnavailable, RouteWithdrawn
import ssh_relay_verified_identity as verified_identity_contract
import ssh_relay_sudo_jobs as sudo_jobs_contract
import ssh_relay_sudo_inspect as sudo_inspect_contract
import hashlib
import ssh_relay_replay_cli as replay_cli
import atexit
import base64
import errno
import getpass
import json
import os
import posixpath
import re
import shlex
import socket
import stat
import subprocess
import sys
import threading
import time
import uuid
from ssh_relay_build import source_sha
from pathlib import Path
from typing import Any

BUFFER_SIZE = 64 * 1024
MAX_OUTPUT_SIZE = 4 * 1024 * 1024
MAX_MESSAGE_SIZE = 96 * 1024 * 1024
DEFAULT_COMMAND_TIMEOUT = 120
DEFAULT_DOWNLOAD_TIMEOUT = 300
DEFAULT_DOWNLOAD_MAX_SIZE = 64 * 1024 * 1024
DEFAULT_UPLOAD_TIMEOUT = 300
DEFAULT_UPLOAD_MAX_SIZE = 64 * 1024 * 1024
DEFAULT_RISKY_RECEIPT_PATH = "~/.local/state/agent-safe/changes.jsonl"
DEFAULT_RECONNECT_WAIT = 30
SSH_KEEPALIVE_INTERVAL = 30
SSH_MONITOR_INTERVAL = 1
SSH_PROBE_INTERVAL = 10
SSH_PROBE_TIMEOUT = 10
RECONNECT_DELAYS = (1, 2, 5, 10, 30)
REQUIRED_SESSION_FIELDS = {
    "host": str,
    "port": int,
    "user": str,
    "daemon_port": int,
    "auth_token": str,
    "pid": int,
    "version": str,
}


class RelayError(Exception):
    """Ожидаемая ошибка relay, предназначенная для вывода пользователю."""


class DaemonUnavailableError(RelayError):
    """Локальный daemon недоступен или не ответил в установленный срок."""


class RussianArgumentParser(argparse.ArgumentParser):
    """ArgumentParser с русскими заголовками и диагностикой."""

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        kwargs.setdefault("add_help", False)
        super().__init__(*args, **kwargs)
        self._positionals.title = "позиционные аргументы"
        self._optionals.title = "параметры"
        self.add_argument("-h", "--help", action="help", help="Показать эту справку и выйти.")

    def format_usage(self) -> str:
        return super().format_usage().replace("usage:", "использование:", 1)

    def format_help(self) -> str:
        return super().format_help().replace("usage:", "использование:", 1)

    def error(self, message: str) -> None:
        message = message.replace("the following arguments are required:", "обязательные аргументы не заданы:")
        message = message.replace("unrecognized arguments:", "неизвестные аргументы:")
        message = message.replace("argument ", "аргумент ")
        message = message.replace("expected one argument", "требуется одно значение")
        message = message.replace("invalid choice:", "недопустимое значение:")
        if message.endswith(": command"):
            message = message[:-len("command")] + "команда"
        self.print_usage(sys.stderr)
        self.exit(2, f"{self.prog}: ошибка: {message}\n")


def parse_port(value: str) -> int:
    try:
        port = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("порт должен быть целым числом") from exc
    if not 1 <= port <= 65535:
        raise argparse.ArgumentTypeError("порт должен находиться в диапазоне от 1 до 65535")
    return port


def parse_positive_seconds(value: str) -> int:
    try:
        seconds = int(value)
    except ValueError as exc:
        raise argparse.ArgumentTypeError("время должно быть целым числом секунд") from exc
    if seconds <= 0:
        raise argparse.ArgumentTypeError("время должно быть положительным числом секунд")
    return seconds


def parse_size_bytes(value: str) -> int:
    """Разбирает размер в байтах с необязательным суффиксом K/M/G."""
    cleaned = value.strip().replace(" ", "")
    match = re.fullmatch(r"(\d+)([A-Za-zА-Яа-я]*)", cleaned)
    if not match:
        raise argparse.ArgumentTypeError("размер должен быть числом байт или значением с суффиксом K, M или G")

    number = int(match.group(1))
    suffix = match.group(2).lower()
    multipliers = {
        "": 1,
        "b": 1,
        "byte": 1,
        "bytes": 1,
        "б": 1,
        "байт": 1,
        "байта": 1,
        "байтов": 1,
        "k": 1024,
        "kb": 1024,
        "kib": 1024,
        "к": 1024,
        "кб": 1024,
        "m": 1024 * 1024,
        "mb": 1024 * 1024,
        "mib": 1024 * 1024,
        "м": 1024 * 1024,
        "мб": 1024 * 1024,
        "g": 1024 * 1024 * 1024,
        "gb": 1024 * 1024 * 1024,
        "gib": 1024 * 1024 * 1024,
        "г": 1024 * 1024 * 1024,
        "гб": 1024 * 1024 * 1024,
    }
    if suffix not in multipliers:
        raise argparse.ArgumentTypeError("поддерживаются только суффиксы K, M или G")
    size = number * multipliers[suffix]
    if size <= 0:
        raise argparse.ArgumentTypeError("размер должен быть положительным")
    return size


def format_bytes(size: int) -> str:
    """Возвращает компактное человекочитаемое представление размера."""
    units = ((1024 * 1024 * 1024, "ГиБ"), (1024 * 1024, "МиБ"), (1024, "КиБ"))
    for factor, suffix in units:
        if size >= factor and size % factor == 0:
            return f"{size // factor} {suffix}"
    return f"{size} байт"


SESSION_NAME_PATTERN = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
DEFAULT_SESSION_NAME = "default"


def state_directory() -> Path:
    """Возвращает фиксированный пользовательский каталог состояния relay."""
    if os.name == "nt":
        base = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
    else:
        base = Path(os.environ.get("XDG_STATE_HOME", Path.home() / ".local" / "state"))
    return base / "ssh_relay"


def legacy_session_file_path() -> Path:
    """Возвращает путь старого одиночного session-файла для совместимости."""
    return state_directory() / ".ssh_relay_session.json"


def sessions_directory() -> Path:
    """Возвращает каталог именованных session-файлов."""
    return state_directory() / "sessions"


def validate_session_name(name: str) -> str:
    """Проверяет имя сессии перед использованием в имени файла."""
    if not SESSION_NAME_PATTERN.fullmatch(name):
        raise RelayError(
            "Недопустимое имя сессии. Используйте 1-64 символа: латинские буквы, цифры, точка, дефис или подчёркивание."
        )
    if name in {".", ".."}:
        raise RelayError("Недопустимое имя сессии.")
    return name


def session_file_path(name: str) -> Path:
    """Возвращает путь нового именованного session-файла."""
    name = validate_session_name(name)
    return sessions_directory() / f"{name}.json"


def existing_session_file_path(name: str) -> Path:
    """Возвращает существующий session-файл с учётом legacy default-сессии."""
    current = session_file_path(name)
    if current.exists():
        return current
    legacy = legacy_session_file_path()
    if name == DEFAULT_SESSION_NAME and legacy.exists():
        return legacy
    return current


def prepare_session_directory() -> None:
    state_directory().mkdir(parents=True, exist_ok=True)
    sessions_directory().mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        os.chmod(state_directory(), 0o700)
        os.chmod(sessions_directory(), 0o700)


def remove_session_file(name: str, expected_token: str | None = None) -> None:
    """Удаляет файл только указанной сессии, если задан ожидаемый токен."""
    try:
        path = existing_session_file_path(name)
        if expected_token is not None and path.exists():
            current = read_session(name)
            if current["auth_token"] != expected_token:
                return
        path.unlink(missing_ok=True)
    except (OSError, RelayError):
        pass


def write_session(name: str, session: dict[str, Any]) -> Path:
    prepare_session_directory()
    path = session_file_path(name)
    temporary = path.with_suffix(".tmp")
    data = json.dumps(session, ensure_ascii=False, indent=2)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(temporary, flags, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as output:
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        os.replace(temporary, path)
        if os.name != "nt":
            os.chmod(path, 0o600)
        if name == DEFAULT_SESSION_NAME:
            legacy_session_file_path().unlink(missing_ok=True)
    finally:
        try:
            temporary.unlink(missing_ok=True)
        except OSError:
            pass
    return path


def read_session(name: str) -> dict[str, Any]:
    path = existing_session_file_path(name)
    if not path.exists():
        raise RelayError(f"Сессия {name} не найдена. Сначала запустите команду daemon --name {name}.")
    try:
        with path.open("r", encoding="utf-8") as source:
            session = json.load(source)
    except (OSError, json.JSONDecodeError) as exc:
        raise RelayError(f"Файл сессии повреждён или недоступен: {path}") from exc

    if not isinstance(session, dict):
        raise RelayError(f"Файл сессии имеет неверный формат: {path}")
    for field, expected_type in REQUIRED_SESSION_FIELDS.items():
        if not isinstance(session.get(field), expected_type):
            raise RelayError(f"Файл сессии имеет неверный формат: отсутствует поле {field}.")
    session.setdefault("name", name)
    session["_session_file_path"] = str(path)
    return session


def iter_session_names() -> list[str]:
    """Возвращает имена всех известных session-файлов."""
    names: set[str] = set()
    directory = sessions_directory()
    if directory.exists():
        for item in directory.glob("*.json"):
            candidate = item.stem
            if SESSION_NAME_PATTERN.fullmatch(candidate):
                names.add(candidate)
    if legacy_session_file_path().exists():
        names.add(DEFAULT_SESSION_NAME)
    return sorted(names)


def read_message(sock: socket.socket) -> dict[str, Any]:
    parts: list[bytes] = []
    size = 0
    while True:
        chunk = sock.recv(BUFFER_SIZE)
        if not chunk:
            break
        size += len(chunk)
        if size > MAX_MESSAGE_SIZE:
            raise RelayError("Полученное сообщение превышает допустимый размер.")
        parts.append(chunk)
    if not parts:
        raise RelayError("Получено пустое сообщение от relay.")
    try:
        result = json.loads(b"".join(parts).decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise RelayError("Получено повреждённое сообщение от relay.") from exc
    if not isinstance(result, dict):
        raise RelayError("Получено сообщение relay неверного формата.")
    return result


def send_message(conn: socket.socket, message: dict[str, Any]) -> None:
    conn.sendall(json.dumps(message, ensure_ascii=False).encode("utf-8"))


def request_daemon(
    session: dict[str, Any],
    action: str,
    *,
    response_timeout: float | None = 5,
    **payload: Any,
) -> dict[str, Any]:
    request = {"auth_token": session["auth_token"], "action": action, **payload}
    try:
        with socket.create_connection(("127.0.0.1", session["daemon_port"]), timeout=5) as sock:
            sock.sendall(json.dumps(request, ensure_ascii=False).encode("utf-8"))
            sock.shutdown(socket.SHUT_WR)
            sock.settimeout(response_timeout)
            return read_message(sock)
    except (ConnectionError, TimeoutError, socket.timeout, OSError) as exc:
        raise DaemonUnavailableError("Daemon недоступен или не ответил вовремя.") from exc


def load_paramiko():
    try:
        import paramiko
    except ImportError as exc:
        raise RelayError("Не установлена зависимость paramiko. Выполните: py -m pip install paramiko") from exc
    return paramiko


def verified_host_key_fingerprint(client: Any) -> str:
    """Отпечаток ключа текущего проверенного и аутентифицированного SSH-транспорта."""
    transport = client.get_transport()
    if transport is None or not transport.is_active() or not transport.is_authenticated():
        raise RelayError("Нет активного аутентифицированного SSH-соединения для risky-команды.")
    key = transport.get_remote_server_key()
    if key is None or not key.asbytes():
        raise RelayError("Невозможно подтвердить ключ текущего SSH-соединения.")
    digest = hashlib.sha256(key.asbytes()).digest()
    return "SHA256:" + base64.b64encode(digest).decode("ascii").rstrip("=")


def execute_remote_command(
    client: Any,
    command: str,
    timeout_seconds: int,
    stdin_data: bytes | None = None,
) -> dict[str, Any]:
    """Выполняет команду без PTY, одновременно вычитывая stdout и stderr."""
    channel = client.get_transport().open_session(timeout=10)
    channel.exec_command(command)
    if stdin_data is not None:
        channel.sendall(stdin_data)
    channel.shutdown_write()
    output: list[bytes] = []
    errors: list[bytes] = []
    total_size = 0
    started = time.monotonic()

    try:
        while True:
            read_any = False
            while channel.recv_ready() and total_size <= MAX_OUTPUT_SIZE:
                chunk = channel.recv(BUFFER_SIZE)
                replay_cli.capture_chunk("stdout", chunk)
                output.append(chunk)
                total_size += len(chunk)
                read_any = True
            while channel.recv_stderr_ready() and total_size <= MAX_OUTPUT_SIZE:
                chunk = channel.recv_stderr(BUFFER_SIZE)
                replay_cli.capture_chunk("stderr", chunk)
                errors.append(chunk)
                total_size += len(chunk)
                read_any = True

            if total_size > MAX_OUTPUT_SIZE:
                raise RelayError(
                    "Вывод удалённой команды превышает допустимый размер 4 МиБ. "
                    "Используйте фильтрацию или запись результата в файл на сервере."
                )
            if channel.exit_status_ready() and not channel.recv_ready() and not channel.recv_stderr_ready():
                break
            if time.monotonic() - started > timeout_seconds:
                raise RelayError(
                    f"Превышено время выполнения команды: {timeout_seconds} с. "
                    "Relay предназначен для коротких команд."
                )
            if not read_any:
                time.sleep(0.01)

        exit_code = channel.recv_exit_status()
        return {
            "ok": True,
            "stdout": b"".join(output).decode("utf-8", errors="replace"),
            "stderr": b"".join(errors).decode("utf-8", errors="replace"),
            "exit_code": exit_code,
        }
    finally:
        channel.close()


def verify_sudo_password(client: Any, sudo_password: str, timeout_seconds: int) -> None:
    """Проверяет sudo-пароль без сохранения результата sudo timestamp."""
    result = execute_remote_command(
        client,
        "sudo -k && sudo -S -p '' -v",
        timeout_seconds,
        stdin_data=(sudo_password + "\n").encode("utf-8"),
    )
    if result.get("exit_code") != 0:
        raise RelayError("Проверка sudo-пароля не прошла. SSH-соединение будет закрыто.")


def execute_sudo_command(
    client: Any,
    command: str,
    timeout_seconds: int,
    sudo_password: str,
) -> dict[str, Any]:
    """Выполняет команду через sudo, передавая пароль только во внутренний stdin."""
    wrapped_command = "sudo -S -p '' -- sh -c " + shlex.quote(command)
    return execute_remote_command(
        client,
        wrapped_command,
        timeout_seconds,
        stdin_data=(sudo_password + "\n").encode("utf-8"),
    )



def quote_posix_path(path: str) -> str:
    """Экранирует POSIX-путь, сохраняя расширение ~/ на удалённой стороне."""
    if path == "~":
        return '"$HOME"'
    if path.startswith("~/"):
        return '"$HOME"/' + shlex.quote(path[2:])
    return shlex.quote(path)


def build_risky_receipt_command(
    *,
    path: str,
    session: dict[str, Any],
    action: str,
    command: str,
    sudo: bool,
) -> str:
    """Формирует POSIX shell-команду для JSONL-записи о risky-изменении на удалённом хосте."""
    if not path.strip():
        raise RelayError("Путь receipt-файла не должен быть пустым.")
    payload = {
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "tool": "ssh_relay",
        "session": session_display_name(session),
        "target": format_session_target(session),
        "action": action,
        "sudo": sudo,
        "command": command,
        "status": "done",
    }
    line = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    directory = posixpath.dirname(path.rstrip("/")) or "."
    return f"mkdir -p {quote_posix_path(directory)} && printf '%s\\n' {shlex.quote(line)} >> {quote_posix_path(path)}"


def execute_risky_receipt(
    client: Any,
    *,
    session: dict[str, Any],
    action: str,
    command: str,
    sudo: bool,
    receipt_path: str,
    timeout_seconds: int,
    sudo_password: str | None,
) -> dict[str, Any]:
    receipt_command = build_risky_receipt_command(
        path=receipt_path,
        session=session,
        action=action,
        command=command,
        sudo=sudo,
    )
    if sudo:
        if sudo_password is None:
            raise RelayError("Нельзя записать sudo receipt: sudo-пароль отсутствует в памяти daemon.")
        result = execute_sudo_command(client, receipt_command, timeout_seconds, sudo_password)
    else:
        result = execute_remote_command(client, receipt_command, timeout_seconds)
    result["receipt_command"] = receipt_command
    result["receipt_path"] = receipt_path
    return result


def normalize_remote_sftp_path(remote_path: str) -> str:
    """Нормализует Windows-style путь для SFTP, не меняя POSIX-пути."""
    if "\\" in remote_path:
        return remote_path.replace("\\", "/")
    return remote_path


def download_remote_file(
    client: Any,
    remote_path: str,
    local_path: str,
    *,
    overwrite: bool,
    create_dirs: bool,
    max_size: int,
    timeout_seconds: int,
) -> dict[str, Any]:
    """Скачивает один обычный удалённый файл через SFTP в локальный файл."""
    if not remote_path.strip():
        raise RelayError("Передан пустой путь удалённого файла.")
    if not local_path.strip():
        raise RelayError("Передан пустой локальный путь для сохранения файла.")

    remote_source = normalize_remote_sftp_path(remote_path)
    target = Path(local_path).expanduser()
    if not target.is_absolute():
        raise RelayError("Локальный путь должен быть абсолютным.")
    if not target.name:
        raise RelayError("Локальный путь должен указывать на файл, а не на корень диска или файловой системы.")
    if target.exists() and target.is_dir():
        raise RelayError("Локальный путь указывает на каталог, а не на файл.")
    if target.exists() and not overwrite:
        raise RelayError("Локальный файл уже существует. Укажите --overwrite для перезаписи.")

    parent = target.parent
    if create_dirs:
        try:
            parent.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise RelayError(f"Не удалось создать локальный каталог для скачивания: {parent}") from exc
    elif not parent.is_dir():
        raise RelayError("Локальный каталог для сохранения не существует. Укажите --create-dirs или создайте его вручную.")

    temporary = target.with_name(f".{target.name}.ssh-relay-{uuid.uuid4().hex}.tmp")
    started = time.monotonic()
    try:
        sftp = client.open_sftp()
    except Exception as exc:
        raise RelayError("Не удалось открыть SFTP-канал через активную SSH-сессию.") from exc
    received = 0
    try:
        try:
            remote_stat = sftp.stat(remote_source)
        except OSError as exc:
            raise RelayError(f"Удалённый файл не найден или недоступен: {remote_source}") from exc

        mode = getattr(remote_stat, "st_mode", 0)
        if stat.S_ISDIR(mode):
            raise RelayError("Удалённый путь указывает на каталог. Скачивание каталогов не поддерживается.")
        if mode and not stat.S_ISREG(mode):
            raise RelayError("Удалённый путь не является обычным файлом. Скачивание специальных файлов не поддерживается.")

        remote_size = int(getattr(remote_stat, "st_size", 0) or 0)
        if remote_size > max_size:
            raise RelayError(
                f"Размер удалённого файла {format_bytes(remote_size)} превышает лимит "
                f"{format_bytes(max_size)}. Перезапустите daemon с большим --download-max-size, "
                "если это безопасно."
            )

        try:
            with sftp.open(remote_source, "rb") as remote_file, temporary.open("xb") as output:
                while True:
                    chunk = remote_file.read(BUFFER_SIZE)
                    if not chunk:
                        break
                    received += len(chunk)
                    if received > max_size:
                        raise RelayError(
                            f"Скачивание остановлено: получено больше лимита {format_bytes(max_size)}."
                        )
                    if time.monotonic() - started > timeout_seconds:
                        raise RelayError(
                            f"Превышено время скачивания файла: {timeout_seconds} с. "
                            "Relay предназначен для коротких контролируемых передач."
                        )
                    output.write(chunk)
                output.flush()
                os.fsync(output.fileno())
        except RelayError:
            raise
        except OSError as exc:
            raise RelayError(f"Ошибка при скачивании или записи файла: {exc}") from exc

        if target.exists() and not overwrite:
            raise RelayError("Локальный файл появился во время скачивания. Повторите команду с --overwrite при необходимости.")
        os.replace(temporary, target)
        return {
            "ok": True,
            "remote_path": remote_source,
            "local_path": str(target),
            "bytes_downloaded": received,
        }
    finally:
        try:
            sftp.close()
        finally:
            try:
                temporary.unlink(missing_ok=True)
            except OSError:
                pass


def remote_parent_directory(remote_path: str) -> str:
    """Возвращает родительский каталог POSIX-пути на удалённой стороне."""
    stripped = remote_path.rstrip("/")
    if not stripped:
        raise RelayError("Удалённый путь должен указывать на файл, а не на корень файловой системы.")
    name = posixpath.basename(stripped)
    if not name or name in {".", ".."}:
        raise RelayError("Удалённый путь должен указывать на файл с допустимым именем.")
    parent = posixpath.dirname(stripped)
    return parent or "."


def ensure_remote_directory(sftp: Any, remote_directory: str, *, create: bool = True,
                            call=lambda operation: operation()) -> bool:
    """Проверяет исходные компоненты SFTP по порядку. False означает отсутствие папки."""
    def inspect(path):
        try:
            attrs = call(lambda: sftp.lstat(path))
        except OSError as exc:
            if exc.errno == errno.ENOENT:
                return False
            raise RelayError("SFTP не подтвердил тип и наличие удалённого каталога.") from exc
        mode = getattr(attrs, "st_mode", 0) or 0
        if stat.S_ISLNK(mode):
            raise RelayError("В пути назначения SFTP обнаружена символическая ссылка.")
        if not stat.S_ISDIR(mode):
            raise RelayError(f"Удалённый путь {path} не является каталогом.")
        return True

    if not remote_directory.strip("/"):
        return inspect(remote_directory or ".")

    # Не сворачиваем «..» и не обращаемся к «link/.» до проверки самого link.
    # mkdir допустим только после последнего перехода к родительской папке.
    for component in re.finditer(r"[^/]+", remote_directory):
        current = remote_directory[:component.end()]
        if inspect(current):
            continue
        if ".." in remote_directory[component.start():].split("/"):
            raise RelayError("Переход через «..» требует существования всех предшествующих каталогов.")
        if not create:
            return False
        if component.group() == ".":
            raise RelayError("SFTP не подтвердил текущий каталог.")
        try:
            call(lambda path=current: sftp.mkdir(path))
        except OSError as exc:
            # При одновременном создании принимаем только обычный каталог.
            if not inspect(current):
                raise RelayError(f"Не удалось создать удалённый каталог: {current}") from exc
        else:
            if not inspect(current):
                raise RelayError(f"SFTP не подтвердил создание каталога: {current}")
    return True


def remote_temporary_path(remote_path: str) -> str:
    """Возвращает временный POSIX-путь рядом с удалённым целевым файлом."""
    stripped = remote_path.rstrip("/")
    parent = remote_parent_directory(stripped)
    name = posixpath.basename(stripped)
    temporary_name = f".{name}.ssh-relay-{uuid.uuid4().hex}.tmp"
    if parent in {"", "."}:
        return temporary_name
    return posixpath.join(parent, temporary_name)


def _upload_target_exists(sftp: Any, path: str) -> bool:
    """Проверяет цель одноразовой загрузки без перехода по ссылке."""
    try:
        attrs = sftp.lstat(path)
    except OSError as exc:
        if exc.errno == errno.ENOENT:
            return False
        raise RelayError("SFTP не подтвердил тип и наличие удалённого файла.") from exc
    mode = getattr(attrs, "st_mode", 0) or 0
    if stat.S_ISDIR(mode):
        raise RelayError("Удалённый путь указывает на каталог, а не на файл.")
    if not stat.S_ISREG(mode):
        raise RelayError("Удалённый путь не указывает на обычный файл.")
    return True


def upload_file_content(
    client: Any,
    local_path: str,
    content: bytes,
    remote_path: str,
    *,
    overwrite: bool,
    create_dirs: bool,
    max_size: int,
    timeout_seconds: int,
) -> dict[str, Any]:
    """Загружает переданное клиентом содержимое файла через SFTP на удалённый сервер."""
    if not local_path.strip():
        raise RelayError("Передан пустой путь локального файла.")
    if not remote_path.strip():
        raise RelayError("Передан пустой путь удалённого файла.")
    remote_target = normalize_remote_sftp_path(remote_path)
    if remote_target.endswith("/"):
        raise RelayError("Удалённый путь должен указывать на файл, а не на каталог.")
    if "\x00" in remote_path:
        raise RelayError("Удалённый путь содержит недопустимый нулевой символ.")

    local_size = len(content)
    if local_size > max_size:
        raise RelayError(
            f"Размер локального файла {format_bytes(local_size)} превышает лимит "
            f"{format_bytes(max_size)}. Перезапустите daemon с большим --upload-max-size, "
            "если это безопасно."
        )

    remote_parent = remote_parent_directory(remote_target)
    temporary = remote_temporary_path(remote_target)
    started = time.monotonic()

    try:
        sftp = client.open_sftp()
    except Exception as exc:
        raise RelayError("Не удалось открыть SFTP-канал через активную SSH-сессию.") from exc

    sent = 0
    temporary_created = False
    try:
        if not ensure_remote_directory(sftp, remote_parent, create=create_dirs):
            raise RelayError("Удалённый каталог назначения не существует. Укажите --create-dirs.")

        if _upload_target_exists(sftp, remote_target) and not overwrite:
            raise RelayError("Удалённый файл уже существует. Укажите --overwrite для перезаписи.")

        try:
            with sftp.open(temporary, "wx") as remote_file:
                temporary_created = True
                for offset in range(0, local_size, BUFFER_SIZE):
                    chunk = content[offset:offset + BUFFER_SIZE]
                    sent += len(chunk)
                    if sent > max_size:
                        raise RelayError(f"Загрузка остановлена: отправлено больше лимита {format_bytes(max_size)}.")
                    if time.monotonic() - started > timeout_seconds:
                        raise RelayError(
                            f"Превышено время загрузки файла: {timeout_seconds} с. "
                            "Relay предназначен для коротких контролируемых передач."
                        )
                    remote_file.write(chunk)
                remote_file.flush()
        except RelayError:
            raise
        except OSError as exc:
            raise RelayError(f"Ошибка при чтении или загрузке файла: {exc}") from exc

        target_exists = _upload_target_exists(sftp, remote_target)
        if target_exists and not overwrite:
            raise RelayError("Удалённый файл появился во время загрузки. Повторите команду с --overwrite при необходимости.")

        # После потери ответа замена уже могла состояться. Не удаляем цель
        # и не повторяем операцию другим способом.
        rename = getattr(sftp, "posix_rename", None) if target_exists else sftp.rename
        if not callable(rename):
            raise RelayError("SFTP не поддерживает безопасную замену существующего файла.")
        try:
            rename(temporary, remote_target)
        except Exception as exc:
            raise RelayError(
                "SFTP не подтвердил переименование. Проверьте файл назначения перед повторной отправкой."
            ) from exc

        temporary_created = False
        return {
            "ok": True,
            "local_path": local_path,
            "remote_path": remote_target,
            "bytes_uploaded": sent,
        }
    finally:
        try:
            if temporary_created:
                sftp.remove(temporary)
        except OSError:
            pass
        finally:
            sftp.close()


def session_display_name(session: dict[str, Any]) -> str:
    return str(session.get("name") or DEFAULT_SESSION_NAME)


def format_session_target(session: dict[str, Any]) -> str:
    return f"{session['user']}@{session['host']}:{session['port']}"


def start_detached_daemon(args: argparse.Namespace) -> int:
    """Запускает daemon в отдельном процессе и ждёт появления активной сессии."""
    if not args.identity_file:
        print("--detach поддерживается только вместе с --identity-file, чтобы не скрывать password prompt.", file=sys.stderr)
        return 2
    if args.ask_key_passphrase:
        print("--detach несовместим с --ask-key-passphrase.", file=sys.stderr)
        return 2
    if args.enable_sudo:
        print("--detach несовместим с --enable-sudo, потому что sudo-пароль вводится интерактивно.", file=sys.stderr)
        return 2

    route = relay_route.Route.from_args(args)
    if route is not None and (not route.identity_file or route.ask_key_passphrase):
        print("--detach через посредника требует --via-identity-file без запроса passphrase.", file=sys.stderr)
        return 2

    session_name = validate_session_name(args.name)
    if check_existing_session(session_name):
        return 1

    command = [
        sys.executable,
        str(Path(__file__).resolve()),
        "daemon",
        "--name", session_name,
        "--host", args.host,
        "--port", str(args.port),
        "--user", args.user,
        "--identity-file", args.identity_file,
        "--command-timeout", str(args.command_timeout),
        "--download-timeout", str(args.download_timeout),
        "--download-max-size", str(args.download_max_size),
        "--upload-timeout", str(args.upload_timeout),
        "--upload-max-size", str(args.upload_max_size),
    ]
    if args.known_hosts:
        command.extend(["--known-hosts", args.known_hosts])
    if route is not None:
        for name in ("via_host", "via_port", "via_user", "via_target_host", "via_target_port",
                     "via_identity_file", "via_known_hosts"):
            value = getattr(args, name, None)
            if value is not None:
                command.extend(["--" + name.replace("_", "-"), str(value)])

    if getattr(args, "peer_routes", None):
        command.extend(["--peer-routes", args.peer_routes])
    for profile in getattr(args, "peer_login", None) or []:
        command.extend(["--peer-login", *profile])
    for confirmation in getattr(args, "confirm_peer_key", None) or []:
        command.extend(["--confirm-peer-key", *confirmation])

    log_path = Path(args.detach_log).expanduser() if args.detach_log else state_directory() / f"{session_name}.daemon.log"
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with log_path.open("ab") as log:
        creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
        child = subprocess.Popen(command, stdout=log, stderr=log, stdin=subprocess.DEVNULL, creationflags=creationflags)

    # Ограничиваем суммарное время запуска, включая перебор резервов.
    deadline = time.monotonic() + (120 if route else 15)
    last_error = "daemon не успел создать активную сессию."
    while time.monotonic() < deadline:
        try:
            if child.poll() is not None:
                last_error = "Дочерний процесс завершился до запуска сессии."
                break
            session = read_session(session_name)
            if session.get("pid") != child.pid:
                raise RelayError("Ожидание сессии запущенного процесса.")
            result = request_daemon(session, "status")
            if result.get("ok") and result.get("status") == "active":
                print(f"Сессия {session_name} запущена в фоне: {format_session_target(session)}")
                print(f"Лог daemon: {log_path}")
                return 0
        except RelayError as exc:
            last_error = str(exc)
        time.sleep(0.5)

    # Не оставляем поздно запустившийся daemon после сообщения об ошибке.
    # Используем только собственный Popen, никогда PID из файла сессии.
    if child.poll() is None:
        child.terminate()
        try:
            child.wait(timeout=5)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()
    print(f"Не удалось подтвердить запуск detached daemon: {last_error}", file=sys.stderr)
    print(f"Проверьте лог: {log_path}", file=sys.stderr)
    return 1


def check_existing_session(name: str) -> bool:
    path = existing_session_file_path(name)
    if not path.exists():
        return False
    try:
        session = read_session(name)
        result = request_daemon(session, "status")
        if result.get("ok"):
            print(
                f"Сессия {name} уже активна: {format_session_target(session)}.",
                file=sys.stderr,
            )
            print(f"Сначала завершите её командой: stop --name {name}", file=sys.stderr)
            return True
    except RelayError:
        remove_session_file(name)
    return False


def daemon(args: argparse.Namespace) -> int:
    try:
        route = relay_route.Route.from_args(args)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    if route is None and any(getattr(args, name, None) for name in ("peer_routes", "peer_login", "confirm_peer_key")):
        print("Параметры резервных VPS требуют --via-host.", file=sys.stderr)
        return 2
    if getattr(args, "enable_sudo_jobs", False) and not args.enable_sudo:
        print("--enable-sudo-jobs требует --enable-sudo.", file=sys.stderr)
        return 2
    if getattr(args, "detach", False):
        return start_detached_daemon(args)

    try:
        session_name = validate_session_name(args.name)
    except RelayError as exc:
        print(str(exc), file=sys.stderr)
        return 2

    if args.ask_key_passphrase and not args.identity_file:
        print("Параметр --ask-key-passphrase допустим только вместе с --identity-file.", file=sys.stderr)
        return 2

    if check_existing_session(session_name):
        return 1

    identity_file: str | None = None
    password: str | None = None
    passphrase: str | None = None
    sudo_password: str | None = None
    via_identity: str | None = None
    via_password: str | None = None
    via_passphrase: str | None = None
    if args.identity_file:
        identity_path = Path(args.identity_file).expanduser()
        if not identity_path.is_file():
            print(f"Файл ключа или сертификата не найден: {identity_path}", file=sys.stderr)
            return 1
        identity_file = str(identity_path)
    try:
        paramiko = load_paramiko()
    except RelayError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    if identity_file:
        if args.ask_key_passphrase:
            passphrase = getpass.getpass(f"Passphrase SSH-ключа для {args.user}@{args.host}: ")
    else:
        password = getpass.getpass(f"SSH-пароль для {args.user}@{args.host}: ")

    try:
        peers = PeerRoutes(args, state_directory(), route) if route else None
    except (ValueError, OSError, sqlite3.Error) as exc:
        print(f"Не удалось прочитать параметры резервных VPS: {exc}", file=sys.stderr)
        return 2

    def open_ssh_client(*, initial=False, failed_route=None) -> Any:
        """Проверяет доступные пути, прежде чем передать SSH-соединение исполнителю."""
        nonlocal via_password, via_passphrase, via_identity
        if peers is not None:
            errors = []
            tried = set()
            choices = peers.candidates()
            choices.sort(key=lambda pair: pair[1] == failed_route)
            while choices and len(tried) < 66:
                choice, candidate = choices.pop(0)
                if (choice, candidate) in tried:
                    continue
                tried.add((choice, candidate))
                primary = choice == "primary"
                try:
                    if primary:
                        if candidate.identity_file:
                            via_path = Path(candidate.identity_file).expanduser()
                            if not via_path.is_file():
                                raise RelayError(f"Файл ключа посредника не найден: {via_path}")
                            via_identity = str(via_path)
                            if candidate.ask_key_passphrase and via_passphrase is None:
                                if not initial:
                                    raise RelayError("Для входа нужен интерактивный ввод passphrase.")
                                via_passphrase = getpass.getpass(
                                    f"Passphrase SSH-ключа посредника {candidate.user}@{candidate.host}: ")
                        elif via_password is None:
                            if not initial:
                                raise RelayError("Для входа нужен интерактивный ввод пароля.")
                            via_password = getpass.getpass(f"SSH-пароль посредника {candidate.user}@{candidate.host}: ")
                    connected = relay_route.open_client(
                        paramiko, candidate, target_host=args.host, target_port=args.port,
                        target_user=args.user, target_known_hosts=args.known_hosts,
                        target_identity=identity_file, target_password=password, target_passphrase=passphrase,
                        via_identity=via_identity if primary else candidate.identity_file,
                        via_password=via_password if primary else None,
                        via_passphrase=via_passphrase if primary else None, keepalive=SSH_KEEPALIVE_INTERVAL,
                    )
                except Exception as exc:
                    errors.append(f"{candidate.host}:{candidate.port} ({exc})")
                    continue
                try:
                    peers.connected(connected, choice, probe_timeout=SSH_PROBE_TIMEOUT)
                except (OfferUnavailable, RouteWithdrawn) as exc:
                    connected.close()
                    errors.append(f"{candidate.host}:{candidate.port} ({exc})")
                    if isinstance(exc, RouteWithdrawn):
                        choices = peers.candidates()
                    continue
                except Exception as exc:
                    connected.close()
                    raise RelayError(f"Ошибка чтения или проверки списка VPS: {exc}") from exc
                return connected
            raise RelayError("Недоступен SSH-маршрут через обратный порт: " + "; ".join(errors))
        new_client = paramiko.SSHClient()
        try:
            if args.known_hosts:
                new_client.load_system_host_keys(args.known_hosts)
            else:
                new_client.load_system_host_keys()
            new_client.set_missing_host_key_policy(paramiko.RejectPolicy())
            new_client.connect(
                args.host,
                port=args.port,
                username=args.user,
                password=password,
                key_filename=identity_file,
                passphrase=passphrase,
                look_for_keys=False,
                allow_agent=False,
                timeout=10,
            )
            transport = new_client.get_transport()
            if transport is None or not transport.is_active() or not transport.is_authenticated():
                raise RelayError("SSH-транспорт не перешёл в активное аутентифицированное состояние.")
            transport.set_keepalive(SSH_KEEPALIVE_INTERVAL)
            return new_client
        except Exception:
            new_client.close()
            raise

    try:
        client = open_ssh_client(initial=True)
    except Exception as exc:
        password = None
        passphrase = None
        via_password = None
        via_passphrase = None
        print(f"Не удалось установить SSH-соединение: {exc}", file=sys.stderr)
        if peers is not None:
            return 1
        if identity_file:
            print(
                "Проверьте доступность сервера, файл ключа или сертификата, его passphrase "
                "и наличие подтверждённого ключа сервера в known_hosts.",
                file=sys.stderr,
            )
        else:
            print(
                "Проверьте доступность сервера, пароль и наличие подтверждённого ключа сервера в known_hosts.",
                file=sys.stderr,
            )
        return 1

    if args.enable_sudo:
        sudo_password = getpass.getpass(f"sudo-пароль для {args.user}@{args.host}: ")
        try:
            verify_sudo_password(client, sudo_password, args.command_timeout)
        except RelayError as exc:
            sudo_password = None
            password = None
            passphrase = None
            via_password = None
            via_passphrase = None
            client.close()
            print(str(exc), file=sys.stderr)
            return 1
        print("Режим sudo включён: пароль проверен и хранится только в памяти daemon.")

    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        server.bind(("127.0.0.1", 0))
        server.listen(5)
        server.settimeout(0.5)
    except OSError as exc:
        server.close()
        sudo_password = None
        password = None
        passphrase = None
        client.close()
        via_password = None
        via_passphrase = None
        print(f"Не удалось открыть локальный порт relay: {exc}", file=sys.stderr)
        return 1

    auth_token = str(uuid.uuid4())
    daemon_port = server.getsockname()[1]
    session = {
        "schema_version": 2,
        "name": session_name,
        "version": __version__,
        "host": args.host,
        "port": args.port,
        "user": args.user,
        "daemon_port": daemon_port,
        "auth_token": auth_token,
        "pid": os.getpid(),
        "sudo_enabled": bool(args.enable_sudo),
        "command_timeout": args.command_timeout,
        "download_timeout": args.download_timeout,
        "download_max_size": args.download_max_size,
        "upload_timeout": args.upload_timeout,
        "upload_max_size": args.upload_max_size,
        "reconnect_wait": DEFAULT_RECONNECT_WAIT,
    }
    if route is not None:
        session["ssh_route"] = client.route.public()
    try:
        session_path = write_session(session_name, session)
    except OSError as exc:
        server.close()
        sudo_password = None
        password = None
        passphrase = None
        via_password = None
        via_passphrase = None
        client.close()
        print(f"Не удалось безопасно записать файл сессии: {exc}", file=sys.stderr)
        return 1

    stop_event = threading.Event()
    reconnect_event = threading.Event()
    command_lock = threading.Lock()
    client_lock = threading.Lock()
    connection_condition = threading.Condition()
    connection_state = "connected"
    daemon_instance_id = str(uuid.uuid4())
    connection_generation = 1
    connection_error: str | None = None
    reconnect_attempt = 0
    cleanup_done = False

    def client_is_active(candidate: Any) -> bool:
        try:
            transport = candidate.get_transport()
            return bool(transport is not None and transport.is_active() and transport.is_authenticated())
        except Exception:
            return False

    def current_client() -> Any:
        with client_lock:
            return client

    def observed_identity(candidate: Any) -> dict[str, Any] | None:
        with client_lock:
            if candidate is not client:
                return None
            generation = connection_generation
        try:
            transport = candidate.get_transport()
            if transport is None or not transport.is_active() or not transport.is_authenticated():
                return None
            key = transport.get_remote_server_key()
            if key is None or not key.get_name():
                return None
            fingerprint = verified_host_key_fingerprint(candidate)
        except (AttributeError, OSError, RelayError):
            return None
        return {
            "schema_version": verified_identity_contract.SCHEMA_VERSION,
            "remote_host": args.host, "remote_port": args.port, "remote_user": args.user,
            "host_key_algorithm": key.get_name(), "remote_host_key_sha256": fingerprint,
            "trusted_known_hosts": True, "daemon_instance_id": daemon_instance_id,
            "connection_generation": generation, "daemon_source_sha": source_sha(),
        }

    def mark_connection_lost(error: object | None = None) -> None:
        """Переводит SSH в восстановление и будит reconnect-worker."""
        nonlocal connection_state, connection_error
        error_text = str(error).strip() if error is not None else ""
        should_report = False
        with connection_condition:
            if stop_event.is_set():
                return
            if connection_state == "connected":
                should_report = True
                connection_state = "reconnecting"
                connection_error = error_text or "SSH-транспорт недоступен."
            elif error_text:
                connection_error = error_text
            connection_condition.notify_all()
        reconnect_event.set()
        if should_report:
            print(f"SSH-соединение потеряно: {connection_error}", file=sys.stderr, flush=True)
            print("Запущено автоматическое восстановление SSH-соединения.", file=sys.stderr, flush=True)

    def connection_snapshot() -> dict[str, Any]:
        candidate = current_client()
        if not client_is_active(candidate):
            mark_connection_lost()
        with connection_condition:
            return {
                "ssh_status": connection_state,
                "last_error": connection_error,
                "reconnect_attempt": reconnect_attempt,
            }

    def wait_for_connection(timeout_seconds: float) -> Any:
        """Ждёт восстановления SSH, но не выполняет и не повторяет удалённую операцию."""
        candidate = current_client()
        if client_is_active(candidate):
            with connection_condition:
                if connection_state != "connected":
                    connection_condition.notify_all()
            return candidate

        mark_connection_lost()
        deadline = time.monotonic() + timeout_seconds
        with connection_condition:
            while True:
                if stop_event.is_set():
                    raise RelayError("Daemon завершает работу; удалённый запрос не выполнялся.")
                if connection_state == "connected":
                    candidate = current_client()
                    if client_is_active(candidate):
                        return candidate
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    details = f" Последняя ошибка: {connection_error}" if connection_error else ""
                    raise RelayError(
                        "SSH-соединение сейчас восстанавливается. Daemon работает, но удалённый запрос "
                        f"не выполнялся за {int(timeout_seconds)} с ожидания. Повторите команду позднее.{details}"
                    )
                connection_condition.wait(timeout=remaining)

    def run_remote_operation(operation_name: str, operation: Any) -> dict[str, Any]:
        """Запускает операцию только на рабочем SSH и не повторяет её после обрыва."""
        with command_lock:
            try:
                operation_client = wait_for_connection(DEFAULT_RECONNECT_WAIT)
            except RelayError as exc:
                # Операция ещё не вызывалась; replay и machine result должны
                # сохранить достоверное not_started при отказе host key/reconnect.
                exc.command_started = False
                raise
            try:
                return operation(operation_client)
            except Exception as exc:
                if not client_is_active(operation_client):
                    mark_connection_lost(exc)
                    raise RelayError(
                        f"SSH-соединение потеряно во время {operation_name}. Результат операции неизвестен; "
                        "операция автоматически не повторялась. Relay восстанавливает соединение для следующих запросов."
                    ) from exc
                raise

    def reconnect_worker() -> None:
        """Последовательно восстанавливает SSH с ограниченным backoff."""
        nonlocal client, connection_state, connection_error, reconnect_attempt, connection_generation
        delay_index = 0
        while not stop_event.is_set():
            reconnect_event.wait(timeout=0.5)
            if stop_event.is_set():
                return
            if not reconnect_event.is_set():
                continue

            candidate = current_client()
            if client_is_active(candidate):
                with connection_condition:
                    connection_state = "connected"
                    connection_error = None
                    reconnect_attempt = 0
                    connection_condition.notify_all()
                reconnect_event.clear()
                delay_index = 0
                continue

            with connection_condition:
                connection_state = "reconnecting"
                reconnect_attempt += 1
                attempt = reconnect_attempt
                connection_condition.notify_all()

            print(
                f"Попытка восстановления SSH-соединения {attempt}: {args.user}@{args.host}:{args.port}",
                file=sys.stderr,
                flush=True,
            )
            try:
                new_client = open_ssh_client(failed_route=getattr(candidate, "route", None))
            except Exception as exc:
                if stop_event.is_set():
                    return
                delay = RECONNECT_DELAYS[min(delay_index, len(RECONNECT_DELAYS) - 1)]
                delay_index += 1
                with connection_condition:
                    connection_state = "disconnected"
                    connection_error = str(exc).strip() or exc.__class__.__name__
                    connection_condition.notify_all()
                print(
                    f"Восстановить SSH-соединение не удалось: {connection_error}. "
                    f"Следующая попытка через {delay} с.",
                    file=sys.stderr,
                    flush=True,
                )
                stop_event.wait(delay)
                continue

            if stop_event.is_set():
                new_client.close()
                return

            with client_lock:
                old_client = client
                client = new_client
                connection_generation += 1
            if old_client is not new_client:
                try:
                    old_client.close()
                except Exception:
                    pass

            with connection_condition:
                connection_state = "connected"
                connection_error = None
                reconnect_attempt = 0
                connection_condition.notify_all()
            reconnect_event.clear()
            delay_index = 0
            print(
                f"SSH-соединение восстановлено: {args.user}@{args.host}:{args.port}",
                file=sys.stderr,
                flush=True,
            )

    replay_store = replay_cli.Store(state_directory())
    replay_store.gc()

    def connection_monitor() -> None:
        """Контролирует состояние транспорта между локальными запросами."""
        next_gc = time.monotonic() + 60
        next_probe = time.monotonic() + SSH_PROBE_INTERVAL
        while not stop_event.wait(SSH_MONITOR_INTERVAL):
            if time.monotonic() >= next_gc:
                replay_store.gc()
                next_gc = time.monotonic() + 60
            candidate = current_client()
            if not client_is_active(candidate):
                mark_connection_lost()
            elif peers is not None and time.monotonic() >= next_probe:
                if not candidate.check_reply(SSH_PROBE_TIMEOUT) and current_client() is candidate:
                    mark_connection_lost("Не получен ответ на контрольный запрос SSH.")
                next_probe = time.monotonic() + SSH_PROBE_INTERVAL

    def cleanup() -> None:
        nonlocal cleanup_done, sudo_password, password, passphrase, connection_state, via_password, via_passphrase
        if cleanup_done:
            return
        cleanup_done = True
        stop_event.set()
        reconnect_event.set()
        with connection_condition:
            connection_state = "stopping"
            connection_condition.notify_all()
        sudo_password = None
        password = None
        passphrase = None
        via_password = None
        via_passphrase = None
        remove_session_file(session_name, auth_token)
        try:
            current_client().close()
        except Exception:
            pass

    atexit.register(cleanup)
    threading.Thread(target=reconnect_worker, name=f"ssh-relay-reconnect-{session_name}", daemon=True).start()
    threading.Thread(target=connection_monitor, name=f"ssh-relay-monitor-{session_name}", daemon=True).start()

    def handle_client(conn: socket.socket) -> None:
        with conn:
            conn.settimeout(5)

            replay_reply: dict[str, Any] = {}
            identity_before_command: dict[str, Any] | None = None

            def reply(message: dict[str, Any]) -> None:
                message = {**replay_reply, **message}
                if identity_before_command is not None and "verified_identity" not in message:
                    message["verified_identity"] = identity_before_command
                    message["identity_observed_before_command"] = True
                    message["identity_current_after_result"] = bool(message.get("ok"))
                try:
                    send_message(conn, message)
                except OSError:
                    pass

            try:
                request = read_message(conn)
                if request.get("auth_token") != auth_token:
                    reply({"ok": False, "protocol_error": "Доступ к relay отклонён."})
                    return

                action = request.get("action")
                if action == "status":
                    snapshot = connection_snapshot()
                    candidate = current_client()
                    observed = (observed_identity(candidate)
                                if snapshot["ssh_status"] == "connected" else None)
                    reply({
                        "ok": True,
                        "status": "active" if snapshot["ssh_status"] == "connected" else snapshot["ssh_status"],
                        "daemon_status": "active",
                        "ssh_status": snapshot["ssh_status"],
                        "last_error": snapshot["last_error"],
                        "reconnect_attempt": snapshot["reconnect_attempt"],
                        "version": __version__,
                        **({"risky_identity_schema_version": 1}
                           if globals().get("_p0_contract_installed") and globals().get("_safe_receipts_installed")
                           else {}),
                        "replay_schema_version": 1,
                        "sudo_enabled": bool(args.enable_sudo),
                        "sudo_inspect_enabled": False,
                        "sudo_job_schema_version": sudo_jobs_contract.SCHEMA,
                        "sudo_jobs_enabled": bool(args.enable_sudo),
                        "name": session_name,
                        "verified_identity_schema_version": verified_identity_contract.SCHEMA_VERSION,
                        "verified_identity": observed,
                        **({"ssh_route": candidate.route.public() if candidate else session["ssh_route"],
                            "verified_intermediate_identity": candidate.intermediary_identity() if observed else None}
                           if route is not None else {}),
                    })
                    return
                if action == "stop":
                    reply({"ok": True, "status": "stopping"})
                    stop_event.set()
                    reconnect_event.set()
                    with connection_condition:
                        connection_condition.notify_all()
                    return
                if action == "sudo_inspect":
                    # Первый этап #58: отказ до SSH, sudo, receipt и replay.
                    # Флаги payload не могут включить ещё не реализованный допуск.
                    reply(sudo_inspect_contract.blocked_result())
                    return
                if action == "sudo_job":
                    operation_entered = False
                    def sudo_job_operation(active_client: Any) -> dict[str, Any]:
                        nonlocal operation_entered
                        operation_entered = True
                        return sudo_jobs_contract.daemon_request(
                            request, observed_identity(active_client), active_client,
                            sudo_password, args.enable_sudo,
                        )
                    try:
                        result = run_remote_operation(
                            "обращения к длительному sudo-заданию",
                            sudo_job_operation,
                        )
                    except Exception:
                        result = {"ok": True, "schema_version": sudo_jobs_contract.SCHEMA,
                                  "state": "not_started" if not operation_entered and isinstance(request.get("sudo_job"), dict) and request["sudo_job"].get("operation") == "start" else "unknown",
                                  "request_not_started": not operation_entered,
                                  "error_code": "sudo_job_connection_unavailable"}
                    reply(result)
                    return
                if action not in {"exec", "sudo_exec", "download", "upload"}:
                    reply({"ok": False, "protocol_error": "Неизвестное действие relay."})
                    return
                if action == "sudo_exec" and not args.enable_sudo:
                    reply({
                        "ok": False,
                        "protocol_error": "Режим sudo не включён. Перезапустите daemon с параметром --enable-sudo.",
                    })
                    return

                if action == "download":
                    remote_path = request.get("remote_path")
                    local_path = request.get("local_path")
                    overwrite = request.get("overwrite")
                    create_dirs = request.get("create_dirs")
                    if not isinstance(remote_path, str) or not isinstance(local_path, str):
                        reply({"ok": False, "protocol_error": "Для скачивания нужны удалённый и локальный путь."})
                        return
                    if not isinstance(overwrite, bool) or not isinstance(create_dirs, bool):
                        reply({"ok": False, "protocol_error": "Некорректные параметры скачивания."})
                        return
                    expected_connection = request.get("expected_download_connection")
                    if expected_connection is not None and not isinstance(expected_connection, str):
                        reply({"ok": False, "protocol_error": "Некорректная привязка скачивания к SSH-соединению."})
                        return

                    def download_on_connection(active_client: Any) -> dict[str, Any]:
                        with client_lock:
                            if active_client is not client:
                                raise RelayError("SSH-соединение изменилось до начала чтения файла.")
                            connection = f"{daemon_instance_id}:{connection_generation}"
                        if expected_connection is not None and connection != expected_connection:
                            raise RelayError("SSH-соединение изменилось во время скачивания. Проверьте частичный файл.")
                        result = download_remote_file(
                            active_client,
                            remote_path,
                            local_path,
                            overwrite=overwrite,
                            create_dirs=create_dirs,
                            max_size=args.download_max_size,
                            timeout_seconds=args.download_timeout,
                        )
                        return {**result, "download_connection": connection}

                    result = run_remote_operation("скачивания файла", download_on_connection)
                    reply(result)
                    return

                if action == "upload":
                    local_path = request.get("local_path")
                    remote_path = request.get("remote_path")
                    content_b64 = request.get("content_b64")
                    overwrite = request.get("overwrite")
                    create_dirs = request.get("create_dirs")
                    if not isinstance(local_path, str) or not isinstance(remote_path, str):
                        reply({"ok": False, "protocol_error": "Для загрузки нужны локальный и удалённый путь."})
                        return
                    if not isinstance(content_b64, str):
                        reply({"ok": False, "protocol_error": "Для загрузки нужно содержимое файла."})
                        return
                    if not isinstance(overwrite, bool) or not isinstance(create_dirs, bool):
                        reply({"ok": False, "protocol_error": "Некорректные параметры загрузки."})
                        return
                    try:
                        content = base64.b64decode(content_b64.encode("ascii"), validate=True)
                    except (ValueError, UnicodeEncodeError):
                        reply({"ok": False, "protocol_error": "Содержимое загружаемого файла повреждено."})
                        return
                    expected_connection = request.get("expected_upload_connection")

                    def upload_on_connection(active_client: Any) -> dict[str, Any]:
                        with client_lock:
                            if active_client is not client:
                                raise RelayError("SSH-соединение изменилось до начала записи.")
                            connection = f"{daemon_instance_id}:{connection_generation}"
                        if expected_connection is not None and connection != expected_connection:
                            raise RelayError("SSH-соединение изменилось во время отправки. Проверьте частичный файл.")
                        result = upload_file_content(
                            active_client,
                            local_path,
                            content,
                            remote_path,
                            overwrite=overwrite,
                            create_dirs=create_dirs,
                            max_size=args.upload_max_size,
                            timeout_seconds=args.upload_timeout,
                        )
                        return {**result, "upload_connection": connection}

                    result = run_remote_operation("загрузки файла", upload_on_connection)
                    reply(result)
                    return

                command = request.get("command")
                if not isinstance(command, str) or not command.strip():
                    reply({"ok": False, "protocol_error": "Передана пустая удалённая команда."})
                    return
                risky = request.get("risky", False)
                receipt_path = request.get("receipt_path", DEFAULT_RISKY_RECEIPT_PATH)
                if not isinstance(risky, bool):
                    reply({"ok": False, "protocol_error": "Некорректный флаг risky."})
                    return
                if not isinstance(receipt_path, str) or not receipt_path.strip():
                    reply({"ok": False, "protocol_error": "Некорректный путь risky receipt."})
                    return

                expected_identity = request.get("expected_verified_identity")
                if expected_identity is not None and not verified_identity_contract.validate_expected(expected_identity):
                    reply({"ok": False, "command_started": False,
                           "error_code": "invalid_expected_identity",
                           "protocol_error": "Ожидаемая SSH identity некорректна."})
                    return
                requested_timeout = request.get("verified_command_timeout")
                if requested_timeout is not None and (type(requested_timeout) is not int or
                                                      not 1 <= requested_timeout <= 3600 or
                                                      request.get("machine") is not True):
                    reply({"ok": False, "command_started": False,
                           "error_code": "invalid_verified_timeout",
                           "protocol_error": "Некорректный конечный тайм-аут машинного запроса."})
                    return
                command_timeout = requested_timeout or args.command_timeout

                if action == "sudo_exec" and sudo_password is None:
                    result = {
                        "ok": False,
                        "protocol_error": "Режим sudo недоступен: sudo-пароль отсутствует в памяти daemon.",
                    }
                else:
                    def execute_with_optional_receipt(active_client: Any) -> dict[str, Any]:
                        nonlocal identity_before_command
                        verified_fingerprint = None
                        if expected_identity is not None:
                            identity_before_command = observed_identity(active_client)
                            if not verified_identity_contract.matches(expected_identity, identity_before_command):
                                return {"ok": False, "command_started": False,
                                        "error_code": "verified_identity_mismatch",
                                        "protocol_error": "SSH identity изменилась: команда не отправлена."}
                        if risky and request.get("machine") is True:
                            verified_fingerprint = verified_host_key_fingerprint(active_client)
                        with replay_cli.capturing(replay_writer):
                            if action == "sudo_exec":
                                command_result = execute_sudo_command(
                                    active_client,
                                    command,
                                    command_timeout,
                                    sudo_password,
                                )
                            else:
                                command_result = execute_remote_command(
                                    active_client,
                                    command,
                                    command_timeout,
                                )
                        if verified_fingerprint is not None:
                            command_result.update(
                                remote_host=args.host,
                                remote_port=args.port,
                                remote_user=args.user,
                                remote_host_key_sha256=verified_fingerprint,
                            )
                        if identity_before_command is not None:
                            command_result["verified_identity"] = identity_before_command
                        if command_result.get("ok") and command_result.get("exit_code") == 0 and risky:
                            receipt = execute_risky_receipt(
                                active_client,
                                session=(
                                    {**session, "remote_host_key_sha256": verified_fingerprint,
                                     **({"verified_identity": identity_before_command}
                                        if identity_before_command is not None else {})}
                                    if verified_fingerprint is not None else session
                                ),
                                action=action,
                                command=command,
                                sudo=(action == "sudo_exec"),
                                receipt_path=receipt_path,
                                timeout_seconds=command_timeout,
                                sudo_password=sudo_password,
                            )
                            command_result["risky_receipt"] = {
                                "path": receipt.get("receipt_path"),
                                "exit_code": receipt.get("exit_code"),
                            }
                            if receipt.get("exit_code") != 0:
                                return {
                                    "ok": False,
                                    "protocol_error": "Удалённая команда выполнена, но risky receipt записать не удалось.",
                                    "command_result": command_result,
                                    "receipt_result": receipt,
                                }
                        return command_result

                    try:
                        replay_cli.validate_request(request)
                    except replay_cli.ReplayError as exc:
                        raise RelayError(str(exc)) from None
                    replay_reply.update(replay_cli.finish(None, request, {}))
                    replay_writer = replay_cli.begin(sys.modules[__name__], request, session)
                    try:
                        result = run_remote_operation(
                            "выполнения sudo-команды" if action == "sudo_exec" else "выполнения команды",
                            execute_with_optional_receipt,
                        )
                    except Exception as exc:
                        replay_reply.update(replay_cli.finish(replay_writer, request, {
                            "command_started": getattr(exc, "command_started", None),
                        }))
                        raise
                    result = replay_cli.finish(replay_writer, request, result)
                reply(result)
            except (socket.timeout, TimeoutError):
                reply({"ok": False, "protocol_error": "Истекло время ожидания локального запроса."})
            except RelayError as exc:
                reply({"ok": False, "protocol_error": str(exc)})
            except Exception as exc:
                reply({"ok": False, "protocol_error": f"Внутренняя ошибка daemon: {exc}"})

    print(f"SSH-соединение установлено: {args.user}@{args.host}:{args.port}")
    print(f"Имя сессии: {session_name}")
    print(f"Relay слушает локальный адрес 127.0.0.1:{daemon_port}")
    print(f"Файл сессии: {session_path}")
    print(f"Режим sudo: {'включён' if args.enable_sudo else 'выключен'}")
    print(
        f"Автовосстановление SSH: включено, ожидание запроса до {DEFAULT_RECONNECT_WAIT} с, "
        f"keepalive {SSH_KEEPALIVE_INTERVAL} с"
    )
    print(f"Для завершения нажмите Ctrl+C или выполните команду: stop --name {session_name}")

    try:
        while not stop_event.is_set():
            try:
                conn, _ = server.accept()
            except socket.timeout:
                continue
            threading.Thread(target=handle_client, args=(conn,), daemon=True).start()
    except KeyboardInterrupt:
        print("\nПолучен Ctrl+C, сессия завершается.")
    finally:
        server.close()
        cleanup()
    return 0


def print_command_result(result: dict[str, Any]) -> int:
    if not result.get("ok"):
        print(f"Ошибка relay: {result.get('protocol_error', 'неизвестная ошибка')}", file=sys.stderr)
        return 1
    if result.get("stdout"):
        sys.stdout.write(result["stdout"])
    if result.get("stderr"):
        sys.stderr.write(result["stderr"])
    return int(result.get("exit_code", 1))


def exec_cmd(args: argparse.Namespace) -> int:
    try:
        session_name = validate_session_name(args.name)
        session = read_session(session_name)
        response_timeout = (
            int(session.get("command_timeout", DEFAULT_COMMAND_TIMEOUT))
            + int(session.get("reconnect_wait", DEFAULT_RECONNECT_WAIT))
            + 10
        )
        result = request_daemon(
            session,
            "exec",
            command=args.remote_command,
            risky=bool(args.risky),
            receipt_path=args.receipt_path,
            response_timeout=response_timeout,
        )
    except DaemonUnavailableError as exc:
        remove_session_file(getattr(args, "name", DEFAULT_SESSION_NAME))
        print(str(exc), file=sys.stderr)
        return 1
    except RelayError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    return print_command_result(result)


def sudo_exec_cmd(args: argparse.Namespace) -> int:
    try:
        session_name = validate_session_name(args.name)
        session = read_session(session_name)
        response_timeout = (
            int(session.get("command_timeout", DEFAULT_COMMAND_TIMEOUT))
            + int(session.get("reconnect_wait", DEFAULT_RECONNECT_WAIT))
            + 10
        )
        result = request_daemon(
            session,
            "sudo_exec",
            command=args.remote_command,
            risky=bool(args.risky),
            receipt_path=args.receipt_path,
            response_timeout=response_timeout,
        )
    except DaemonUnavailableError as exc:
        remove_session_file(getattr(args, "name", DEFAULT_SESSION_NAME))
        print(str(exc), file=sys.stderr)
        return 1
    except RelayError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    return print_command_result(result)


def download_cmd(args: argparse.Namespace) -> int:
    try:
        session_name = validate_session_name(args.name)
        session = read_session(session_name)
        local_path = Path(args.local_path).expanduser().resolve(strict=False)
        response_timeout = (
            int(session.get("download_timeout", DEFAULT_DOWNLOAD_TIMEOUT))
            + int(session.get("reconnect_wait", DEFAULT_RECONNECT_WAIT))
            + 10
        )
        result = request_daemon(
            session,
            "download",
            response_timeout=response_timeout,
            remote_path=args.remote_path,
            local_path=str(local_path),
            overwrite=bool(args.overwrite),
            create_dirs=bool(args.create_dirs),
        )
    except DaemonUnavailableError as exc:
        remove_session_file(getattr(args, "name", DEFAULT_SESSION_NAME))
        print(str(exc), file=sys.stderr)
        return 1
    except RelayError as exc:
        print(str(exc), file=sys.stderr)
        return 1

    if not result.get("ok"):
        print(f"Ошибка relay: {result.get('protocol_error', 'неизвестная ошибка')}", file=sys.stderr)
        return 1

    bytes_downloaded = int(result.get("bytes_downloaded", 0))
    print(f"Скачано: {format_bytes(bytes_downloaded)}")
    print(f"Удалённый файл: {result.get('remote_path', args.remote_path)}")
    print(f"Локальный файл: {result.get('local_path', local_path)}")
    return 0


def upload_cmd(args: argparse.Namespace) -> int:
    try:
        session_name = validate_session_name(args.name)
        session = read_session(session_name)
        local_path = Path(args.local_path).expanduser().resolve(strict=False)
        if not local_path.is_file():
            raise RelayError(f"Локальный файл не найден или не является обычным файлом: {local_path}")
        local_size = local_path.stat().st_size
        max_size = int(session.get("upload_max_size", DEFAULT_UPLOAD_MAX_SIZE))
        if local_size > max_size:
            raise RelayError(
                f"Размер локального файла {format_bytes(local_size)} превышает лимит "
                f"{format_bytes(max_size)}. Перезапустите daemon с большим --upload-max-size, если это безопасно."
            )
        content_b64 = base64.b64encode(local_path.read_bytes()).decode("ascii")
        response_timeout = (
            int(session.get("upload_timeout", DEFAULT_UPLOAD_TIMEOUT))
            + int(session.get("reconnect_wait", DEFAULT_RECONNECT_WAIT))
            + 10
        )
        result = request_daemon(
            session,
            "upload",
            response_timeout=response_timeout,
            local_path=str(local_path),
            content_b64=content_b64,
            remote_path=args.remote_path,
            overwrite=bool(args.overwrite),
            create_dirs=bool(args.create_dirs),
        )
    except DaemonUnavailableError as exc:
        remove_session_file(getattr(args, "name", DEFAULT_SESSION_NAME))
        print(str(exc), file=sys.stderr)
        return 1
    except RelayError as exc:
        print(str(exc), file=sys.stderr)
        return 1
    except OSError as exc:
        print(f"Не удалось прочитать локальный файл: {exc}", file=sys.stderr)
        return 1

    if not result.get("ok"):
        print(f"Ошибка relay: {result.get('protocol_error', 'неизвестная ошибка')}", file=sys.stderr)
        return 1

    bytes_uploaded = int(result.get("bytes_uploaded", 0))
    print(f"Загружено: {format_bytes(bytes_uploaded)}")
    print(f"Локальный файл: {result.get('local_path', local_path)}")
    print(f"Удалённый файл: {result.get('remote_path', args.remote_path)}")
    return 0


def stop_one_session(name: str) -> int:
    try:
        session = read_session(name)
        result = request_daemon(session, "stop")
    except DaemonUnavailableError as exc:
        remove_session_file(name)
        print(f"{name}: {exc}", file=sys.stderr)
        print(f"{name}: файл неактивной сессии удалён; завершение daemon не подтверждено.", file=sys.stderr)
        return 1
    except RelayError as exc:
        print(f"{name}: {exc}", file=sys.stderr)
        return 1

    if not result.get("ok"):
        print(f"{name}: не удалось остановить relay: {result.get('protocol_error', 'неизвестная ошибка')}", file=sys.stderr)
        return 1
    print(f"{name}: команда завершения отправлена активному daemon.")
    return 0


def stop(args: argparse.Namespace) -> int:
    if args.all:
        names = iter_session_names()
        if not names:
            print("Известные сессии не найдены.")
            return 0
        exit_code = 0
        for name in names:
            if stop_one_session(name) != 0:
                exit_code = 1
        return exit_code
    try:
        name = validate_session_name(args.name)
    except RelayError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    return stop_one_session(name)


def print_status(name: str, session: dict[str, Any], result: dict[str, Any]) -> None:
    ssh_status = str(result.get("ssh_status", result.get("status", "unknown")))
    ssh_labels = {
        "connected": "подключено",
        "reconnecting": "восстанавливается",
        "disconnected": "временно недоступно, автоповтор продолжается",
        "stopping": "завершается",
        "active": "состояние SSH не поддерживается старой версией daemon",
    }
    print(f"Сессия: {name}")
    print("Daemon: активен")
    print(f"SSH: {ssh_labels.get(ssh_status, ssh_status)}")
    print(f"SSH-сервер: {format_session_target(session)}")
    print(f"Локальный порт: {session['daemon_port']}")
    print(f"Версия relay: {result.get('version', session['version'])}")
    print(f"Режим sudo: {'включён' if result.get('sudo_enabled') else 'выключен'}")
    if ssh_status != "connected":
        print(f"Попытка восстановления: {int(result.get('reconnect_attempt', 0) or 0)}")
        if result.get("last_error"):
            print(f"Последняя ошибка SSH: {result['last_error']}")
    print(f"Файл сессии: {session.get('_session_file_path', existing_session_file_path(name))}")


def status_one_session(name: str, *, cleanup_stale: bool) -> int:
    try:
        session = read_session(name)
        result = request_daemon(session, "status")
    except DaemonUnavailableError as exc:
        if cleanup_stale:
            remove_session_file(name)
        print(f"{name}: {exc}", file=sys.stderr)
        return 1
    except RelayError as exc:
        print(f"{name}: {exc}", file=sys.stderr)
        return 1

    if not result.get("ok") or result.get("daemon_status", "active") != "active":
        print(f"{name}: daemon не подтвердил активное состояние.", file=sys.stderr)
        return 1
    print_status(name, session, result)
    return 0 if result.get("ssh_status", result.get("status")) == "connected" else 1


def status(args: argparse.Namespace) -> int:
    if args.all:
        names = iter_session_names()
        if not names:
            print("Известные сессии не найдены.")
            return 0
        exit_code = 0
        first = True
        for name in names:
            if not first:
                print()
            first = False
            if status_one_session(name, cleanup_stale=False) != 0:
                exit_code = 1
        return exit_code
    try:
        name = validate_session_name(args.name)
    except RelayError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    return status_one_session(name, cleanup_stale=True)


def list_sessions(_: argparse.Namespace) -> int:
    names = iter_session_names()
    if not names:
        print("Известные сессии не найдены.")
        return 0

    print("Имя\tСостояние\tSSH\tSudo\tПорт relay\tВерсия")
    exit_code = 0
    for name in names:
        try:
            session = read_session(name)
            result = request_daemon(session, "status")
            ssh_status = result.get("ssh_status", result.get("status"))
            if result.get("ok") and ssh_status == "connected":
                state = "активна"
                sudo = "вкл." if result.get("sudo_enabled") else "выкл."
                version = str(result.get("version", session["version"]))
            elif result.get("ok") and ssh_status == "reconnecting":
                state = "восстановление"
                sudo = "вкл." if result.get("sudo_enabled") else "выкл."
                version = str(result.get("version", session["version"]))
                exit_code = 1
            elif result.get("ok") and ssh_status == "disconnected":
                state = "SSH недоступен"
                sudo = "вкл." if result.get("sudo_enabled") else "выкл."
                version = str(result.get("version", session["version"]))
                exit_code = 1
            else:
                state = "ошибка"
                sudo = "?"
                version = str(session["version"])
                exit_code = 1
            print(f"{name}\t{state}\t{format_session_target(session)}\t{sudo}\t{session['daemon_port']}\t{version}")
        except RelayError:
            exit_code = 1
            try:
                session = read_session(name)
                target = format_session_target(session)
                port = session.get("daemon_port", "?")
                version = session.get("version", "?")
            except RelayError:
                target = "?"
                port = "?"
                version = "?"
            print(f"{name}\tнедоступна\t{target}\t?\t{port}\t{version}")
    return exit_code


def add_session_name_argument(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--name",
        "-n",
        default=DEFAULT_SESSION_NAME,
        help=f"Имя relay-сессии, по умолчанию {DEFAULT_SESSION_NAME}.",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = RussianArgumentParser(
        description="Локальный SSH-relay для коротких неинтерактивных удалённых команд.",
    )
    parser.add_argument("-v", "--version", action="version", version=f"ssh_relay {__version__}", help="Показать версию и выйти.")
    subparsers = parser.add_subparsers(dest="command", required=True, parser_class=RussianArgumentParser)

    daemon_parser = subparsers.add_parser(
        "daemon", help="Открыть SSH-сессию и запустить локальный relay."
    )
    add_session_name_argument(daemon_parser)
    daemon_parser.add_argument("--host", required=True, help="SSH-цель; при --via-host это имя конечного узла в known_hosts.")
    daemon_parser.add_argument("--port", type=parse_port, default=22, help="Порт SSH-сервера, по умолчанию 22.")
    daemon_parser.add_argument("--user", "-u", default=getpass.getuser(), help="Имя SSH-пользователя.")
    daemon_parser.add_argument(
        "--identity-file",
        "-i",
        help=(
            "Путь к приватному SSH-ключу или OpenSSH-сертификату *-cert.pub; "
            "если не задан, запрашивается SSH-пароль."
        ),
    )
    daemon_parser.add_argument(
        "--ask-key-passphrase",
        action="store_true",
        help="Запросить passphrase для зашифрованного ключа, указанного через --identity-file.",
    )
    daemon_parser.add_argument(
        "--known-hosts",
        help="Путь к проверенному файлу known_hosts; по умолчанию используется ~/.ssh/known_hosts.",
    )
    daemon_parser.add_argument("--peer-routes", choices=("accept", "ignore"),
                               help="accept — принять список резервных VPS, ignore — не запрашивать его по SFTP.")
    daemon_parser.add_argument("--peer-login", nargs=4, action="append", metavar=("HOST", "PORT", "USER", "KEY"),
                               help="Местные данные входа для конкретного резервного VPS. Допускается повторение.")
    daemon_parser.add_argument("--confirm-peer-key", nargs=3, action="append", metavar=("ID", "OLD", "NEW"),
                               help="Подтвердить замену указанного отпечатка VPS на новый вместе с accept.")
    daemon_parser.add_argument("--via-host", help="SSH-посредник, через который открыт обратный порт конечного узла.")
    daemon_parser.add_argument("--via-port", type=parse_port, help="SSH-порт посредника, по умолчанию 22.")
    daemon_parser.add_argument("--via-user", help="Отдельный SSH-пользователь посредника.")
    daemon_parser.add_argument("--via-target-host", help="Адрес обратного порта на посреднике, по умолчанию 127.0.0.1.")
    daemon_parser.add_argument("--via-target-port", type=parse_port, help="Обязательный номер обратного порта на посреднике.")
    daemon_parser.add_argument("--via-identity-file", help="Отдельный SSH-ключ посредника; иначе запрашивается его пароль.")
    daemon_parser.add_argument("--via-known-hosts", help="Проверенный known_hosts посредника; по умолчанию ~/.ssh/known_hosts.")
    daemon_parser.add_argument("--via-ask-key-passphrase", action="store_true", help="Запросить passphrase ключа посредника.")
    daemon_parser.add_argument(
        "--command-timeout",
        type=parse_positive_seconds,
        default=DEFAULT_COMMAND_TIMEOUT,
        help=f"Предельное время одной команды в секундах, по умолчанию {DEFAULT_COMMAND_TIMEOUT}.",
    )
    daemon_parser.add_argument(
        "--download-timeout",
        type=parse_positive_seconds,
        default=DEFAULT_DOWNLOAD_TIMEOUT,
        help=f"Предельное время одного скачивания в секундах, по умолчанию {DEFAULT_DOWNLOAD_TIMEOUT}.",
    )
    daemon_parser.add_argument(
        "--download-max-size",
        type=parse_size_bytes,
        default=DEFAULT_DOWNLOAD_MAX_SIZE,
        help=f"Предельный размер одного скачиваемого файла, по умолчанию {format_bytes(DEFAULT_DOWNLOAD_MAX_SIZE)}.",
    )
    daemon_parser.add_argument(
        "--upload-timeout",
        type=parse_positive_seconds,
        default=DEFAULT_UPLOAD_TIMEOUT,
        help=f"Предельное время одной загрузки файла в секундах, по умолчанию {DEFAULT_UPLOAD_TIMEOUT}.",
    )
    daemon_parser.add_argument(
        "--upload-max-size",
        type=parse_size_bytes,
        default=DEFAULT_UPLOAD_MAX_SIZE,
        help=f"Предельный размер одного загружаемого файла, по умолчанию {format_bytes(DEFAULT_UPLOAD_MAX_SIZE)}.",
    )
    daemon_parser.add_argument(
        "--enable-sudo",
        action="store_true",
        help="Разрешить sudo-exec и sudo-job с ручным вводом sudo-пароля в терминале daemon.",
    )
    daemon_parser.add_argument(
        "--enable-sudo-jobs", action="store_true", help=argparse.SUPPRESS,
    )
    daemon_parser.add_argument(
        "--detach",
        action="store_true",
        help="Запустить daemon в отдельном фоне и дождаться активной сессии. Требует --identity-file без passphrase prompt и без sudo.",
    )
    daemon_parser.add_argument(
        "--detach-log",
        help="Путь к лог-файлу detached daemon; по умолчанию используется каталог состояния ssh_relay.",
    )
    daemon_parser.set_defaults(handler=daemon)

    exec_parser = subparsers.add_parser("exec", help="Выполнить одну команду через активный relay.")
    add_session_name_argument(exec_parser)
    exec_parser.add_argument(
        "--risky",
        action="store_true",
        help="После успешной команды записать JSONL receipt об изменении на удалённом хосте.",
    )
    exec_parser.add_argument(
        "--receipt-path",
        default=DEFAULT_RISKY_RECEIPT_PATH,
        help=f"Удалённый JSONL-файл для --risky, по умолчанию {DEFAULT_RISKY_RECEIPT_PATH}.",
    )
    exec_parser.add_argument("remote_command", help="Неинтерактивная команда для удалённого сервера.")
    exec_parser.set_defaults(handler=exec_cmd)

    sudo_exec_parser = subparsers.add_parser(
        "sudo-exec",
        help="Выполнить одну неинтерактивную команду через sudo в активном relay.",
    )
    add_session_name_argument(sudo_exec_parser)
    sudo_exec_parser.add_argument(
        "--risky",
        action="store_true",
        help="После успешной sudo-команды записать JSONL receipt об изменении на удалённом хосте.",
    )
    sudo_exec_parser.add_argument(
        "--receipt-path",
        default=DEFAULT_RISKY_RECEIPT_PATH,
        help=f"Удалённый JSONL-файл для --risky, по умолчанию {DEFAULT_RISKY_RECEIPT_PATH}.",
    )
    sudo_exec_parser.add_argument("remote_command", help="Неинтерактивная команда для удалённого сервера без префикса sudo.")
    sudo_exec_parser.set_defaults(handler=sudo_exec_cmd)

    download_parser = subparsers.add_parser("download", help="Скачать один файл с удалённого сервера через активный relay.")
    add_session_name_argument(download_parser)
    download_parser.add_argument("remote_path", help="Путь удалённого файла для скачивания.")
    download_parser.add_argument("local_path", help="Локальный файл или папка для сохранения под исходным именем. Для новой папки укажите разделитель в конце и --create-dirs.")
    download_parser.add_argument("--overwrite", action="store_true", help="Перезаписать локальный файл, если он уже существует.")
    download_parser.add_argument("--create-dirs", action="store_true", help="Создать локальный каталог назначения, если он отсутствует.")
    download_parser.set_defaults(handler=download_cmd)

    upload_parser = subparsers.add_parser("upload", help="Загрузить один файл на удалённый сервер через активный relay.")
    add_session_name_argument(upload_parser)
    upload_parser.add_argument("local_path", help="Путь локального файла для загрузки.")
    upload_parser.add_argument("remote_path", help="Удалённый файл или папка для сохранения под исходным именем. Для новой папки укажите разделитель в конце и --create-dirs.")
    upload_parser.add_argument("--overwrite", action="store_true", help="Перезаписать удалённый файл, если он уже существует.")
    upload_parser.add_argument("--create-dirs", action="store_true", help="Создать удалённый каталог назначения, если он отсутствует.")
    upload_parser.set_defaults(handler=upload_cmd)

    stop_parser = subparsers.add_parser("stop", help="Корректно остановить активный daemon.")
    add_session_name_argument(stop_parser)
    stop_parser.add_argument("--all", action="store_true", help="Остановить все известные relay-сессии через их токены.")
    stop_parser.set_defaults(handler=stop)

    status_parser = subparsers.add_parser("status", help="Проверить активную сессию daemon.")
    add_session_name_argument(status_parser)
    status_parser.add_argument("--all", action="store_true", help="Проверить все известные relay-сессии.")
    status_parser.set_defaults(handler=status)

    list_parser = subparsers.add_parser("list", help="Показать все известные relay-сессии.")
    list_parser.set_defaults(handler=list_sessions)
    return parser


def main() -> int:
    parser = build_parser()
    args = parser.parse_args()
    return int(args.handler(args))


if __name__ == "__main__":
    sys.exit(main())
