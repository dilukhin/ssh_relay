#!/usr/bin/env python3
"""Длительные передачи через SFTP и SSH exec поверх существующих action relay.

Новый CLI передаёт/получает файл небольшими подтверждаемыми чанками. Старые
клиенты продолжают использовать прежние функции core: install() сохраняет их
как fallback для запросов без служебного envelope.
"""

from __future__ import annotations

from contextlib import contextmanager

import base64
import errno
import json
import os
import posixpath
import re
import socket
import stat
import sys
import threading
import zlib
import time
from pathlib import Path
from typing import Any, Callable

TRANSFER_ENVELOPE_PREFIX = "ssh-relay-transfer-v1:"
TRANSFER_CHUNK_SIZE = 1024 * 1024
DEFAULT_IDLE_TIMEOUT = 60.0
PROGRESS_INTERVAL = 1.0

_core: Any | None = None
_legacy_download: Callable[..., dict[str, Any]] | None = None
_legacy_upload: Callable[..., dict[str, Any]] | None = None


def install(core_module: Any) -> None:
    """Подменяет только transfer-функции core, сохраняя legacy fallback."""
    global _core, _legacy_download, _legacy_upload
    if _core is core_module and _legacy_download is not None and _legacy_upload is not None:
        return
    _core = core_module
    _legacy_download = core_module.download_remote_file
    _legacy_upload = core_module.upload_file_content
    core_module.download_remote_file = download_remote_file
    core_module.upload_file_content = upload_file_content


def _require_core() -> Any:
    if _core is None:
        raise RuntimeError("ssh_relay_transfers.install() не был вызван")
    return _core


def encode_transfer_path(local_path: str, **metadata: Any) -> str:
    """Упаковывает служебные параметры в поле local_path без изменения wire-протокола."""
    payload = {"local_path": local_path, **metadata}
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    token = base64.urlsafe_b64encode(raw).decode("ascii")
    return TRANSFER_ENVELOPE_PREFIX + token


def decode_transfer_path(value: str) -> dict[str, Any] | None:
    if not value.startswith(TRANSFER_ENVELOPE_PREFIX):
        return None
    token = value[len(TRANSFER_ENVELOPE_PREFIX):]
    try:
        raw = base64.urlsafe_b64decode(token.encode("ascii"))
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeError, json.JSONDecodeError) as exc:
        raise _require_core().RelayError("Повреждены служебные параметры передачи файла.") from exc
    if not isinstance(data, dict) or not isinstance(data.get("local_path"), str):
        raise _require_core().RelayError("Некорректные служебные параметры передачи файла.")
    return data


def local_partial_path(target: Path) -> Path:
    return target.with_name(f".{target.name}.ssh-relay.part")


def publish_download(partial: Path, target: Path, *, overwrite: bool) -> None:
    if overwrite:
        os.replace(partial, target)
        return
    if os.name == "nt":
        os.rename(partial, target)  # На Windows rename отказывается заменять существующий файл.
        return
    try:
        os.link(partial, target)
    except OSError as exc:
        if not sys.platform.startswith("linux") or exc.errno not in (errno.EPERM, errno.EOPNOTSUPP, errno.ENOSYS):
            raise
        # FAT/exFAT не поддерживают жёсткие ссылки. Linux умеет публиковать
        # без замены непосредственно через renameat2(..., RENAME_NOREPLACE).
        import ctypes
        libc = ctypes.CDLL(None, use_errno=True)
        if not hasattr(libc, "renameat2"):
            raise
        if libc.renameat2(-100, os.fsencode(partial), -100, os.fsencode(target), 1):
            error = ctypes.get_errno()
            raise OSError(error, os.strerror(error), target) from exc
        return
    partial.unlink()


def remote_partial_path(remote_target: str) -> str:
    stripped = remote_target.rstrip("/")
    parent = posixpath.dirname(stripped) or "."
    name = posixpath.basename(stripped)
    partial_name = f".{name}.ssh-relay.part"
    return partial_name if parent == "." else posixpath.join(parent, partial_name)


def percent(transferred_bytes: int, total_bytes: int) -> float:
    if total_bytes <= 0:
        return 100.0
    return max(0.0, min(100.0, transferred_bytes * 100.0 / total_bytes))


def progress_snapshot(transferred_bytes: int, total_bytes: int, elapsed: float,
                      *, initial_offset: int = 0) -> dict[str, float | int]:
    safe_elapsed = max(0.0, elapsed)
    new_bytes = max(0, transferred_bytes - initial_offset)
    speed = new_bytes / safe_elapsed if safe_elapsed > 0 else 0.0
    return {
        "transferred_bytes": transferred_bytes,
        "total_bytes": total_bytes,
        "percent": percent(transferred_bytes, total_bytes),
        "elapsed": safe_elapsed,
        "speed": speed,
    }


def format_progress(snapshot: dict[str, float | int]) -> str:
    return (
        "Прогресс: "
        f"transferred_bytes={int(snapshot['transferred_bytes'])} "
        f"total_bytes={int(snapshot['total_bytes'])} "
        f"percent={float(snapshot['percent']):.1f} "
        f"elapsed={float(snapshot['elapsed']):.1f}s "
        f"speed={float(snapshot['speed']):.1f}B/s"
    )


class ProgressPrinter:
    """Редко печатает прогресс; финальное состояние можно форсировать."""

    def __init__(self, *, started: float | None = None, interval: float = PROGRESS_INTERVAL,
                 initial_offset: int = 0) -> None:
        self.initial_offset = initial_offset
        self.started = time.monotonic() if started is None else started
        self.interval = interval
        self._last_print = self.started - interval
        self._last_transferred = -1

    def maybe_print(self, transferred_bytes: int, total_bytes: int, *, force: bool = False) -> bool:
        now = time.monotonic()
        if transferred_bytes == self._last_transferred and not force:
            return False
        if not force and now - self._last_print < self.interval:
            return False
        snapshot = progress_snapshot(transferred_bytes, total_bytes, now - self.started,
                                     initial_offset=self.initial_offset)
        print(format_progress(snapshot), flush=True)
        self._last_print = now
        self._last_transferred = transferred_bytes
        return True


def _positive_float(meta: dict[str, Any], key: str, fallback: float) -> float:
    try:
        value = float(meta.get(key, fallback))
    except (TypeError, ValueError):
        value = fallback
    if value <= 0:
        value = fallback
    return value


def _effective_timeout(meta: dict[str, Any], fallback: float) -> tuple[float, str]:
    idle = _positive_float(meta, "idle_timeout", DEFAULT_IDLE_TIMEOUT)
    remaining = _positive_float(meta, "remaining_timeout", fallback)
    hard = max(0.001, float(fallback))
    effective = max(0.001, min(idle, remaining, hard))
    reason = "общий предел времени передачи" if remaining <= idle and remaining <= hard else "отсутствие прогресса"
    return effective, reason


def _set_sftp_timeout(sftp: Any, timeout_seconds: float) -> None:
    try:
        channel = sftp.get_channel()
        channel.settimeout(timeout_seconds)
    except (AttributeError, OSError):
        pass


def _timed_call(meta: dict[str, Any], fallback_timeout: float, operation: Callable[[], Any]) -> Any:
    core = _require_core()
    timeout_seconds, reason = _effective_timeout(meta, fallback_timeout)
    if meta.get("phase") == "finish" and meta.get("kind") == "upload":
        message = f"Истекло время ожидания подтверждения финальной записи ({timeout_seconds:g} с)."
    elif reason == "отсутствие прогресса":
        message = f"Передача остановлена: нет прогресса в течение {timeout_seconds:g} с."
    else:
        message = f"Передача остановлена: превышен общий предел времени ({timeout_seconds:g} с осталось)."
    started = time.monotonic()
    try:
        result = operation()
    except (socket.timeout, TimeoutError) as exc:
        raise core.RelayError(message) from exc
    if time.monotonic() - started > timeout_seconds:
        raise core.RelayError(message)
    return result


def _remote_stat_regular(sftp: Any, remote_path: str) -> Any:
    core = _require_core()
    try:
        attrs = sftp.stat(remote_path)
    except (socket.timeout, TimeoutError):
        raise
    except OSError as exc:
        raise core.RelayError(f"Удалённый файл не найден или недоступен: {remote_path}") from exc
    mode = getattr(attrs, "st_mode", 0)
    if mode and stat.S_ISDIR(mode):
        raise core.RelayError("Удалённый путь указывает на каталог, а не на файл.")
    if mode and not stat.S_ISREG(mode):
        raise core.RelayError("Удалённый путь не является обычным файлом.")
    return attrs


def _optional_stat(
    sftp: Any,
    path: str,
    meta: dict[str, Any],
    fallback_timeout: float,
) -> Any | None:
    try:
        return _timed_call(meta, fallback_timeout, lambda: sftp.lstat(path))
    except OSError as exc:
        if exc.errno == errno.ENOENT:
            return None
        raise _require_core().RelayError("SFTP не подтвердил тип и наличие удалённого пути.") from exc


def _remote_target_state(
    sftp: Any,
    remote_target: str,
    meta: dict[str, Any],
    fallback_timeout: float,
) -> tuple[bool, Any | None]:
    core = _require_core()
    attrs = _optional_stat(sftp, remote_target, meta, fallback_timeout)
    if attrs is None:
        return False, None
    mode = getattr(attrs, "st_mode", 0)
    if mode and stat.S_ISDIR(mode):
        if meta["phase"] == "probe":
            return True, attrs
        raise core.RelayError("Удалённый путь указывает на каталог, а не на файл.")
    if not mode or not stat.S_ISREG(mode):
        raise core.RelayError("Удалённый путь существует, но не является обычным файлом.")
    return True, attrs


def _optional_stat_size(
    sftp: Any,
    path: str,
    meta: dict[str, Any],
    fallback_timeout: float,
) -> int | None:
    attrs = _optional_stat(sftp, path, meta, fallback_timeout)
    if attrs is None:
        return None
    size = getattr(attrs, "st_size", None)
    if (not stat.S_ISREG(getattr(attrs, "st_mode", 0) or 0)
            or type(size) is not int or size < 0):
        raise _require_core().RelayError("SFTP не подтвердил обычный частичный файл и его размер.")
    return size


def _ensure_remote_directory(
    sftp: Any,
    remote_directory: str,
    meta: dict[str, Any],
    fallback_timeout: float,
) -> None:
    """Создаёт каталоги, не принимая SFTP timeout за отсутствие пути."""
    core = _require_core()
    if remote_directory in {"", "."}:
        return
    normalized = posixpath.normpath(remote_directory)
    if normalized == "/":
        return

    current = "/" if normalized.startswith("/") else ""
    for part in normalized.strip("/").split("/"):
        if not part or part == ".":
            continue
        current = posixpath.join(current, part) if current else part
        attrs = _optional_stat(sftp, current, meta, fallback_timeout)
        if attrs is None:
            try:
                _timed_call(meta, fallback_timeout, lambda path=current: sftp.mkdir(path))
            except OSError as exc:
                # Папку мог одновременно создать другой процесс.
                attrs = _optional_stat(sftp, current, meta, fallback_timeout)
                if attrs is None:
                    raise core.RelayError(f"Не удалось создать удалённый каталог: {current}") from exc
            else:
                continue
        if not stat.S_ISDIR(getattr(attrs, "st_mode", 0) or 0):
            raise core.RelayError(f"Удалённый путь {current} существует, но не является каталогом.")


class _SubsystemRejected(Exception):
    """Конечный сервер ответил SSH_MSG_CHANNEL_FAILURE на запрос sftp."""


@contextmanager
def _transfer_channel(client: Any, deadline: float):
    transport = client.get_transport()
    if transport is None or not transport.is_active() or not transport.is_authenticated():
        raise _require_core().RelayError("Нет подтверждённого SSH-соединения для передачи.")
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError
    channel = transport.open_session(timeout=remaining)
    # settimeout ограничивает чтение, но не ожидание ответа на exec/subsystem.
    remaining = max(0.001, deadline - time.monotonic())
    channel.settimeout(remaining)
    timer = threading.Timer(remaining, channel.close)
    timer.daemon = True
    timer.start()
    try:
        yield channel
    finally:
        timer.cancel()
        channel.close()
        if time.monotonic() >= deadline:
            raise TimeoutError


def _request_sftp(channel: Any, *, detect_rejection: bool) -> None:
    from paramiko.common import MSG_CHANNEL_FAILURE

    # Paramiko превращает и FAILURE, и CLOSE в SSHException("Channel closed.").
    # Наблюдаем только ответ на единственный запрос этого нового канала.
    # Таблица класса остаётся общей и неизменной; daemon сериализует операции.
    transport = channel.get_transport()
    handlers = getattr(transport, "_channel_handler_table", {})
    original = handlers.get(MSG_CHANNEL_FAILURE)
    if not detect_rejection or original is None:
        channel.invoke_subsystem("sftp")
        return
    rejected = threading.Event()

    def observe_failure(recipient: Any, message: Any) -> None:
        if recipient is channel:
            rejected.set()
        original(recipient, message)

    transport._channel_handler_table = {**handlers, MSG_CHANNEL_FAILURE: observe_failure}
    try:
        channel.invoke_subsystem("sftp")
    except Exception as exc:
        if rejected.is_set() and transport.is_active():
            raise _SubsystemRejected from exc
        raise
    finally:
        transport._channel_handler_table = handlers


def read_optional_sftp_file(client: Any, path: str, limit: int) -> bytes | None:
    """Читает небольшой файл. Только ENOENT и явный отказ подсистемы означают отсутствие."""
    import paramiko

    try:
        with _transfer_channel(client, time.monotonic() + 10) as channel:
            _request_sftp(channel, detect_rejection=True)
            with paramiko.SFTPClient(channel) as sftp:
                try:
                    stream = sftp.open(path, "rb")
                except FileNotFoundError:
                    return None
                with stream:
                    return stream.read(limit + 1)
    except _SubsystemRejected:
        return None


def _exec_file_command(size: int | None = None, mtime: int = 0, offset: int = 0) -> str:
    # Имя файла идёт как данные stdin. Точка сохраняет конечные переводы строки
    # при подстановке shell. stat и dd работают с одним открытым дескриптором.
    command = ('p=$(cat && printf .) && p=${p%.} && test -f "$p" && exec 3<"$p" && '
               'test -f /proc/self/fd/3 && ')
    file_stat = "stat -Lc '%s %Y' /proc/self/fd/3"
    if size is None:
        return command + file_stat
    return (command + f'test "$({file_stat})" = "{size} {mtime}" && '
            f'exec dd bs={TRANSFER_CHUNK_SIZE} skip={offset // TRANSFER_CHUNK_SIZE} count=1 <&3')


def _stream_response(channel, limit, deadline):
    core = _require_core()
    data = bytearray()
    while True:
        if time.monotonic() >= deadline:
            raise TimeoutError
        if channel.recv_stderr_ready():
            channel.recv_stderr(32768)
        if channel.recv_ready():
            data.extend(channel.recv(65536))
            if len(data) > limit:
                raise core.RelayError("exec-stream: сервер передал больше ожидаемого объёма.")
            continue
        if ((channel.eof_received or channel.closed) and channel.exit_status_ready()
                and not channel.recv_ready() and not channel.recv_stderr_ready()):
            break
        time.sleep(0.005)
    code = channel.recv_exit_status()
    return data, code


def _build_windows_command() -> str:
    # Только код из установленного пакета. В команду не попадают поля запроса.
    source = Path(__file__).with_name("ssh_relay_windows_transfer.py").read_bytes()
    payload = base64.b64encode(zlib.compress(source)).decode("ascii")
    return ('py.exe -3 -I -S -c "import base64,zlib,sys; '
            "sys.platform == 'win32' or sys.exit(17); "
            f"exec(zlib.decompress(base64.b64decode('{payload}')))\"")


# Загружаем вместе с модулем, до первого запроса. Обновление файлов пакета
# после запуска не должно менять код, который отправляет работающий daemon.
try:
    _WINDOWS_COMMAND = _build_windows_command()
except OSError:
    # Повреждение комплекта Windows не должно мешать status и stop.
    _WINDOWS_COMMAND = None


class _WindowsFinishRejected(Exception):
    """Получен явный отказ до попытки публикации."""


def _windows_request(client, deadline, path, meta, limit, *, content=b"", **options):
    core = _require_core()
    if _WINDOWS_COMMAND is None:
        raise core.RelayError("Помощник Windows недоступен. Восстановите пакет и перезапустите daemon.")
    if len(path.encode("utf-8")) > 4096:
        raise core.RelayError("Слишком длинный путь Windows.")
    request = {key: meta.get(key) for key in ("kind", "phase", "expected_size", "expected_mtime",
                                               "total_size", "sha256", "discard_partial", "resume")}
    request.update(path=path, offset=meta.get("offset", 0), length=len(content), **options)
    with _transfer_channel(client, deadline) as channel:
        channel.exec_command(_WINDOWS_COMMAND)
        # Часы разных машин несопоставимы. Передаём оставшееся время после открытия канала.
        request["timeout"] = deadline - time.monotonic()
        if request["timeout"] <= 0:
            raise TimeoutError
        header = json.dumps(request, ensure_ascii=True).encode("ascii") + b"\n"
        channel.sendall(header + content)
        channel.shutdown_write()
        data, code = _stream_response(channel, limit, deadline)
    if code != 0:
        if code == -1:
            raise core.RelayError("Канал SSH закрыт без кода завершения помощника Windows.")
        reason = {11: "Недопустимый путь Windows, тип файла или ссылка.",
                  12: "Файл назначения или частичный файл уже существует.",
                  13: "Изменился исходный или частичный файл либо блок пришёл не полностью.",
                  14: "Не совпадает SHA-256 файла или его начала.",
                  15: "Исходный файл не найден.",
                  16: "Размер удалённого файла превышает лимит --download-max-size.",
                  18: "Ошибка доступа или ввода-вывода на Windows. Проверьте состояние файла.",
                  19: "Истекло время проверки файла на Windows."}
        if meta["phase"] == "finish" and code in (11, 12, 13, 14, 19):
            raise _WindowsFinishRejected(reason[code])
        raise core.RelayError(reason.get(code, f"Windows не подтвердила операцию (код {code}). "
                                         "Проверьте доступность py.exe -3 и Python 3.12+ через SSH."))
    return data


def _exec_file_request(client: Any, path: str, meta: dict[str, Any], max_size: int,
                       deadline: float) -> dict[str, Any]:
    core = _require_core()
    probe = meta["phase"] == "probe"
    windows = meta.get("windows") is True
    if probe:
        offset = meta.get("offset", 0)
        if windows and (type(offset) is not int or not 0 <= offset <= max_size):
            raise core.RelayError("Недопустимый размер проверяемой части файла.")
        limit = 128 if windows else 96
    else:
        size, mtime, offset = (meta.get(k) for k in ("expected_size", "expected_mtime", "offset"))
        if (any(type(n) is not int for n in (size, mtime, offset))
                or not 0 <= offset < size <= max_size or (not windows and offset % TRANSFER_CHUNK_SIZE)):
            raise core.RelayError("Некорректные параметры блока exec-stream.")
        limit = min(TRANSFER_CHUNK_SIZE, size - offset)
    if windows:
        data = _windows_request(client, deadline, path, meta, limit, limit_bytes=max_size)
    else:
        command = _exec_file_command() if probe else _exec_file_command(size, mtime, offset)
        with _transfer_channel(client, deadline) as channel:
            channel.exec_command(command)
            channel.sendall(path.encode("utf-8"))
            channel.shutdown_write()
            data, code = _stream_response(channel, limit, deadline)
            if code != 0:
                raise core.RelayError(f"exec-stream: чтение не подтверждено, код завершения {code}.")

    result = {"ok": True, "backend": "exec-stream", "local_path": meta["local_path"], "remote_path": path}
    if probe:
        pattern = rb"([0-9]+) (-?[0-9]+) ([a-f0-9]{64})\n" if windows else rb"([0-9]+) (-?[0-9]+)\n"
        match = re.fullmatch(pattern, data)
        if not match:
            raise core.RelayError("exec-stream: сервер не подтвердил размер и время изменения файла.")
        size, mtime = map(int, match.groups()[:2])
        if windows:
            result["sha256"] = match[3].decode("ascii")
        if size > max_size:
            raise core.RelayError("Размер удалённого файла превышает лимит --download-max-size.")
    else:
        if len(data) != limit:
            raise core.RelayError("exec-stream: удалённый файл оборвался до конца блока.")
        result.update(chunk_b64=base64.b64encode(data).decode("ascii"), transferred_bytes=offset + len(data))
    return {**result, "total_bytes": size, "remote_mtime": mtime}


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
    """Возвращает probe/chunk для нового CLI или делегирует legacy download."""
    meta = decode_transfer_path(local_path)
    if meta is None:
        assert _legacy_download is not None
        return _legacy_download(
            client,
            remote_path,
            local_path,
            overwrite=overwrite,
            create_dirs=create_dirs,
            max_size=max_size,
            timeout_seconds=timeout_seconds,
        )

    core = _require_core()
    if meta.get("kind") != "download":
        raise core.RelayError("Некорректный тип служебного transfer-запроса.")
    phase = meta.get("phase")
    if phase not in {"probe", "chunk"}:
        raise core.RelayError("Некорректная фаза скачивания.")
    if not remote_path.strip():
        raise core.RelayError("Передан пустой путь удалённого файла.")

    remote_source = core.normalize_remote_sftp_path(remote_path)
    backend = meta.get("backend")
    if backend is None:
        # Клиент до 0.15 не фиксирует способ передачи между запросами.
        try:
            sftp = client.open_sftp()
        except Exception as exc:
            raise core.RelayError("Не удалось открыть SFTP-канал через активную SSH-сессию.") from exc
        try:
            return _sftp_download(sftp, remote_source, meta, max_size, timeout_seconds)
        finally:
            sftp.close()

    if backend not in ("auto", "exec-stream", "sftp") or (backend == "auto" and phase != "probe"):
        raise core.RelayError("Некорректный способ скачивания.")
    if "\x00" in remote_source:
        raise core.RelayError("Имя удалённого файла содержит нулевой байт.")
    timeout, _ = _effective_timeout(meta, timeout_seconds)
    deadline = time.monotonic() + timeout

    def transfer() -> dict[str, Any]:
        rejected = False
        if backend != "exec-stream":
            import paramiko
            try:
                with _transfer_channel(client, deadline) as channel:
                    _request_sftp(channel, detect_rejection=backend == "auto")
                    with paramiko.SFTPClient(channel) as sftp:
                        return _sftp_download(sftp, remote_source, meta, max_size, timeout_seconds)
            except _SubsystemRejected:
                rejected = True
            except core.RelayError as exc:
                raise core.RelayError(f"Способ sftp: {exc}") from exc
            except (EOFError, paramiko.SSHException) as exc:
                raise core.RelayError("SFTP: канал закрыт или подсистема недоступна.") from exc
        try:
            result = _exec_file_request(client, remote_path, meta, max_size, deadline)
        except TimeoutError:
            raise
        except Exception as exc:
            prefix = "Сервер отклонил подсистему SFTP. " if rejected else ""
            detail = str(exc) if isinstance(exc, core.RelayError) else "Сервер не подтвердил запрос SSH exec."
            raise core.RelayError(f"{prefix}Способ exec-stream: {detail}") from exc
        return {**result, "sftp_rejected": rejected}

    return _timed_call(meta, timeout_seconds, transfer)


def _sftp_download(sftp: Any, remote_source: str, meta: dict[str, Any],
                   max_size: int, timeout_seconds: int) -> dict[str, Any]:
    core = _require_core()
    effective_timeout, _ = _effective_timeout(meta, timeout_seconds)
    _set_sftp_timeout(sftp, effective_timeout)
    attrs = _timed_call(meta, timeout_seconds, lambda: _remote_stat_regular(sftp, remote_source))
    remote_size = int(getattr(attrs, "st_size", 0) or 0)
    remote_mtime = int(getattr(attrs, "st_mtime", 0) or 0)
    if remote_size > max_size:
        raise core.RelayError(
            f"Размер удалённого файла {core.format_bytes(remote_size)} превышает лимит "
            f"{core.format_bytes(max_size)}. Перезапустите daemon с большим --download-max-size, если это безопасно."
        )

    base_result = {
        "ok": True,
        "backend": "sftp",
        "remote_path": remote_source,
        "local_path": meta["local_path"],
        "total_bytes": remote_size,
        "remote_mtime": remote_mtime,
    }
    if meta["phase"] == "probe":
        if remote_size == 0:
            # Для пустого файла не будет запроса блока. Проверяем право чтения сейчас.
            with _timed_call(meta, timeout_seconds, lambda: sftp.open(remote_source, "rb")):
                pass
        return base_result

    expected_size = meta.get("expected_size")
    expected_mtime = meta.get("expected_mtime")
    if not isinstance(expected_size, int) or expected_size != remote_size:
        raise core.RelayError("Удалённый файл изменился во время скачивания: изменился размер.")
    if isinstance(expected_mtime, int) and expected_mtime != 0 and remote_mtime != expected_mtime:
        raise core.RelayError("Удалённый файл изменился во время скачивания: изменилось время модификации.")

    offset = meta.get("offset")
    if not isinstance(offset, int) or offset < 0 or offset > remote_size:
        raise core.RelayError("Некорректное смещение чанка скачивания.")
    if offset == remote_size:
        return {**base_result, "chunk_b64": "", "transferred_bytes": offset}

    read_size = min(TRANSFER_CHUNK_SIZE, remote_size - offset)
    remote_file = None
    try:
        remote_file = _timed_call(meta, timeout_seconds, lambda: sftp.open(remote_source, "rb"))
        remote_file.seek(offset)
        chunk = _timed_call(meta, timeout_seconds, lambda: remote_file.read(read_size))
    except core.RelayError:
        raise
    except OSError as exc:
        raise core.RelayError(f"Ошибка при скачивании файла: {exc}") from exc
    finally:
        if remote_file is not None:
            try:
                remote_file.close()
            except (AttributeError, OSError):
                pass
    if not chunk:
        raise core.RelayError("Удалённый файл перестал отдавать данные до ожидаемого конца.")
    return {
        **base_result,
        "chunk_b64": base64.b64encode(chunk).decode("ascii"),
        "transferred_bytes": offset + len(chunk),
    }


def _upload_command(phase, path_length, offset, size, overwrite, create_dirs, discard, *, pinned=False):
    """Путь, ожидаемая пара устройство/inode и данные идут по stdin."""
    common = (
        "set -efu; umask 077; export LC_ALL=C; unset CDPATH; "
        f"p=$(dd bs=1 count={path_length} 2>/dev/null && printf .); "
        'p=${p%.}; test "${#p}" -eq ' + str(path_length) + '; '
        'case "$p" in /*) cd /;; *) p="./$p";; esac; '
        'd=${p%/*}; p="./${p##*/}"; t="./.${p##*/}.ssh-relay.part"; '
    )
    common += 'IFS= read -r expected; ' if pinned else 'expected=""; '
    # Входим в папки по компонентам без раскрытия шаблонов. После cd
    # подмена имени родителя не перенаправит запись в другую папку.
    common += (
        'created=0; IFS=/; set -- $d; unset IFS; '
        'for component do case "$component" in ""|.) continue;; esac; '
        'q="./$component"; test ! -L "$q" || exit 11; '
        'if test ! -e "$q"; then '
    )
    if phase == "probe":
        common += 'test -z "$expected" || exit 15; echo "0 - 0 -"; exit 0; '
    elif phase == "begin" and create_dirs:
        common += ('test -z "$expected" || test "$expected" = - || exit 15; '
                   'mkdir "$q"; created=1; ')
    else:
        common += 'exit 15; '
    common += (
        'fi; before=$(stat -c %d:%i "$q"); cd -P "$q" || exit 15; '
        'test "$before" = "$(stat -c %d:%i .)" || exit 15; done; '
        'identity=$(stat -c %d:%i .); '
        'case "$expected" in "") ;; -) test "$created" = 1 || exit 15;; '
        '*) test "$expected" = "$identity" || exit 15;; esac; '
        'test ! -L "$p" || exit 11; '
    )
    if phase == "probe":
        common += 'if test -d "$p"; then id=$(stat -c %d:%i "$p"); echo "D $id"; exit 0; fi; '
    common += (
        'test ! -L "$t" || exit 11; '
        'exists=0; part=-; '
        'if test -e "$p"; then test -f "$p" || exit 11; exists=1; fi; '
        'if test -e "$t"; then test -f "$t" && test "$(stat -c %h "$t")" = 1 || exit 11; '
        'part=$(stat -c %s "$t"); fi; '
    )
    if phase == "probe":
        return common + 'echo "$exists $part 1 $identity"'

    if not overwrite:
        common += 'test "$exists" = 0 || exit 12; '
    if phase == "begin":
        if discard:
            common += 'if test "$part" != -; then rm "$t"; fi; '
        return common + '(set -C; : > "$t"); bytes=$(stat -c %s "$t"); echo "$bytes $identity"'
    if phase == "chunk":
        return common + (f'test "$part" = {offset} || exit 13; '
                         'dd bs=65536 of="$t" oflag=append,nofollow conv=notrunc,nocreat 2>/dev/null; '
                         'stat -c %s "$t"')
    # В режиме без замены ln атомарно отказывает, если имя успел занять другой процесс.
    publish = 'mv -fT "$t" "$p"; ' if overwrite else 'ln -T "$t" "$p"; rm "$t"; '
    return common + (f'test "$part" = {size} || exit 13; '
                     'expected=$(cat); actual=$(sha256sum < "$t"); '
                     'test "${actual%% *}" = "$expected" || exit 14; '
                     + publish + 'stat -c %s "$p"')


def _directory_probe(meta, backend):
    # Старые клиенты не умеют повторить проверку с уточнённым именем.
    if meta.get("detect_directory") is not True:
        raise _require_core().RelayError("Удалённый путь указывает на каталог, а не на файл.")
    return {"ok": True, "backend": backend, "target_is_directory": True}


def _exec_upload(client, path, meta, content, overwrite, create_dirs, deadline):
    core = _require_core()
    phase, total = meta["phase"], meta["total_size"]
    offset = meta.get("offset", 0)
    if type(offset) is not int or not 0 <= offset <= total:
        raise core.RelayError("Некорректное смещение отправки.")
    if phase == "chunk":
        if not 0 < len(content) <= min(TRANSFER_CHUNK_SIZE, total - offset):
            raise core.RelayError("Некорректный размер блока отправки.")
    elif content:
        raise core.RelayError("Данные допускаются только при записи блока.")
    windows = meta.get("windows") is True
    resume = windows and phase == "begin" and meta.get("resume") is True
    if phase == "finish" or resume:
        checksum = meta.get("sha256")
        if not isinstance(checksum, str) or not re.fullmatch("[0-9a-f]{64}", checksum):
            raise core.RelayError("Для проверки файла нужен SHA-256.")
        if not windows:
            content = checksum.encode("ascii")

    if windows:
        data = _windows_request(client, deadline, path, meta, 96, content=content,
                                overwrite=overwrite, create_dirs=create_dirs)
        path = path.replace("\\", "/")
    else:
        raw = path.encode("utf-8")
        if len(raw) > 4096 or posixpath.basename(path) in ("", ".", ".."):
            raise core.RelayError("Недопустимый путь назначения.")
        identity = meta.get("directory_id")
        if identity is not None:
            if not isinstance(identity, str) or not re.fullmatch(r"[0-9]{1,20}:[0-9]{1,20}|-", identity):
                raise core.RelayError("Некорректный идентификатор каталога.")
            if identity == "-" and (phase != "begin" or not create_dirs):
                raise core.RelayError("Не подтверждён каталог назначения.")
            raw_header = identity.encode("ascii") + b"\n"
        else:
            raw_header = b""
        command = _upload_command(phase, len(raw), offset, total, overwrite, create_dirs,
                                  meta.get("discard_partial"), pinned=identity is not None)
        with _transfer_channel(client, deadline) as channel:
            channel.exec_command(command)
            channel.sendall(raw + raw_header + content)
            channel.shutdown_write()
            data, code = _stream_response(channel, 96, deadline)
            if code != 0:
                reason = {11: "Недопустимый тип файла или ссылка.", 12: "Файл уже существует.",
                          13: "Размер частичного файла изменился.", 14: "Не совпадает SHA-256.",
                          15: "Каталог назначения отсутствует или изменился."}
                raise core.RelayError(reason.get(code, f"Запись не подтверждена, код завершения {code}."))

    result = dict(ok=True, backend="exec-stream", local_path=meta["local_path"], remote_path=path,
                  total_bytes=total, partial_path=remote_partial_path(path))
    if phase == "probe":
        if windows:
            if data == b"D\n":
                return _directory_probe(meta, "exec-stream")
            match = re.fullmatch(rb"([01]) (-|[0-9]+) ([01])\n", data)
        else:
            folder = re.fullmatch(rb"D ([0-9]+:[0-9]+)\n", data)
            if folder:
                return dict(_directory_probe(meta, "exec-stream"), directory_id=folder[1].decode("ascii"))
            match = re.fullmatch(rb"([01]) (-|[0-9]+) ([01]) (-|[0-9]+:[0-9]+)\n", data)
        if not match:
            raise core.RelayError("Не удалось проверить назначение.")
        target, part, parent = match.group(1, 2, 3)
        if not windows:
            if (parent == b"0") != (match[4] == b"-"):
                raise core.RelayError("Сервер не подтвердил каталог назначения.")
            result["directory_id"] = match[4].decode("ascii")
        if parent == b"0" and not create_dirs:
            raise core.RelayError("Каталог назначения отсутствует. Укажите --create-dirs.")
        return dict(result, target_exists=target == b"1", parent_exists=parent == b"1",
                    partial_size=None if part == b"-" else int(part))
    if not windows and phase == "begin":
        created = re.fullmatch(rb"0 ([0-9]+:[0-9]+)\n", data)
        if not created:
            raise core.RelayError("Сервер не подтвердил создание файла в каталоге назначения.")
        return dict(result, bytes_uploaded=0, directory_id=created[1].decode("ascii"))
    expected = {"begin": offset if resume else 0, "chunk": offset + len(content), "finish": total}[phase]
    if data != f"{expected}\n".encode("ascii"):
        raise core.RelayError("Сервер не подтвердил размер после записи.")
    return dict(result, bytes_uploaded=expected)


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
    """Обрабатывает probe/begin/chunk/finish нового upload или legacy upload."""
    meta = decode_transfer_path(local_path)
    if meta is None:
        assert _legacy_upload is not None
        return _legacy_upload(
            client,
            local_path,
            content,
            remote_path,
            overwrite=overwrite,
            create_dirs=create_dirs,
            max_size=max_size,
            timeout_seconds=timeout_seconds,
        )

    core = _require_core()
    if meta.get("kind") != "upload":
        raise core.RelayError("Некорректный тип служебного transfer-запроса.")
    phase = meta.get("phase")
    if phase not in {"probe", "begin", "chunk", "finish"}:
        raise core.RelayError("Некорректная фаза загрузки.")
    total_size = meta.get("total_size")
    if type(total_size) is not int or total_size < 0:
        raise core.RelayError("Некорректный размер загружаемого файла.")
    if total_size > max_size:
        raise core.RelayError(
            f"Размер локального файла {core.format_bytes(total_size)} превышает лимит "
            f"{core.format_bytes(max_size)}. Перезапустите daemon с большим --upload-max-size, если это безопасно."
        )
    if not remote_path.strip() or "\x00" in remote_path:
        raise core.RelayError("Удалённый путь должен указывать на допустимое имя файла.")

    backend = meta.get("backend")
    if backend not in (None, "auto", "sftp", "exec-stream") or (backend == "auto" and phase != "probe"):
        raise core.RelayError("Некорректный способ отправки.")

    def via_sftp(sftp):
        path = core.normalize_remote_sftp_path(remote_path)
        if posixpath.basename(path) in ("", ".", ".."):
            if phase == "probe":
                return _directory_probe(meta, "sftp")
            raise core.RelayError("Для записи требуется имя файла.")
        result = _sftp_upload(sftp, path, meta, content,
                              overwrite, create_dirs, timeout_seconds)
        return {**result, "backend": "sftp"}

    if backend is None:
        # Совместимость с CLI до 0.17.
        try:
            sftp = client.open_sftp()
        except Exception as exc:
            raise core.RelayError("Не удалось открыть SFTP-канал через активную SSH-сессию.") from exc
        try:
            return via_sftp(sftp)
        finally:
            sftp.close()

    timeout, _ = _effective_timeout(meta, timeout_seconds)
    deadline = time.monotonic() + timeout

    def transfer():
        rejected = False
        if backend != "exec-stream":
            import paramiko
            try:
                with _transfer_channel(client, deadline) as channel:
                    _request_sftp(channel, detect_rejection=backend == "auto")
                    with paramiko.SFTPClient(channel) as sftp:
                        return via_sftp(sftp)
            except _SubsystemRejected:
                rejected = True
            except TimeoutError:
                raise
            except (OSError, EOFError, paramiko.SSHException) as exc:
                raise core.RelayError("SFTP не подтвердил операцию. Проверьте состояние файла.") from exc
        try:
            if phase == "probe" and posixpath.basename(remote_path) in ("", ".", ".."):
                result = _directory_probe(meta, "exec-stream")
            else:
                result = _exec_upload(client, remote_path, meta, content, overwrite, create_dirs, deadline)
        except _WindowsFinishRejected as exc:
            return {"ok": False, "upload_rejected": True, "protocol_error": str(exc)}
        except TimeoutError:
            raise
        except Exception as exc:
            prefix = "Сервер отклонил подсистему SFTP. " if rejected else ""
            detail = str(exc) if isinstance(exc, core.RelayError) else "Исход операции неизвестен. Проверьте файл."
            raise core.RelayError(f"{prefix}Способ exec-stream: {detail}") from exc
        return {**result, "sftp_rejected": rejected}

    return _timed_call(meta, timeout_seconds, transfer)


def _sftp_upload(sftp, remote_target, meta, content, overwrite, create_dirs, timeout_seconds):
    core = _require_core()
    phase, total_size = meta["phase"], meta["total_size"]
    remote_target = remote_target.rstrip("/")
    remote_parent = core.remote_parent_directory(remote_target)
    partial = remote_partial_path(remote_target)
    effective_timeout, _ = _effective_timeout(meta, timeout_seconds)
    _set_sftp_timeout(sftp, effective_timeout)

    parent = _optional_stat(sftp, remote_parent, meta, timeout_seconds)
    if parent is None and create_dirs and phase == "begin":
        _ensure_remote_directory(sftp, remote_parent, meta, timeout_seconds)
        parent = _optional_stat(sftp, remote_parent, meta, timeout_seconds)
    parent_exists = parent is not None
    if parent_exists:
        if not stat.S_ISDIR(getattr(parent, "st_mode", 0) or 0):
            raise core.RelayError("Удалённый родительский путь не является обычным каталогом.")
    elif not (create_dirs and phase == "probe"):
        raise core.RelayError("Удалённый каталог назначения не существует. Укажите --create-dirs.")

    target_exists, attrs = _remote_target_state(sftp, remote_target, meta, timeout_seconds)
    if attrs is not None and stat.S_ISDIR(getattr(attrs, "st_mode", 0) or 0):
        return _directory_probe(meta, "sftp")
    partial_size = _optional_stat_size(sftp, partial, meta, timeout_seconds)

    if phase == "probe":
        return {
            "ok": True,
            "local_path": meta["local_path"],
            "remote_path": remote_target,
            "total_bytes": total_size,
            "target_exists": target_exists,
            "partial_path": partial,
            "partial_size": partial_size,
            "parent_exists": parent_exists,
        }

    if phase == "begin":
        if target_exists and not overwrite:
            raise core.RelayError("Удалённый файл уже существует. Укажите --overwrite для перезаписи.")
        discard_partial = bool(meta.get("discard_partial", False))
        if partial_size is not None:
            if not discard_partial:
                raise core.RelayError(
                    f"Найден частичный удалённый файл {partial} размером {partial_size} байт. "
                    "Автоматическое resume не поддерживается; сначала проверьте состояние, затем используйте --discard-partial для явного перезапуска."
                )
            _timed_call(meta, timeout_seconds, lambda: sftp.remove(partial))
        remote_file = None
        try:
            remote_file = _timed_call(meta, timeout_seconds, lambda: sftp.open(partial, "wx"))
            _timed_call(meta, timeout_seconds, remote_file.flush)
        except core.RelayError:
            raise
        except OSError as exc:
            raise core.RelayError(f"Не удалось создать временный удалённый файл: {partial}") from exc
        finally:
            if remote_file is not None:
                try:
                    remote_file.close()
                except (AttributeError, OSError):
                    pass
        return {
            "ok": True,
            "local_path": meta["local_path"],
            "remote_path": remote_target,
            "partial_path": partial,
            "bytes_uploaded": 0,
            "total_bytes": total_size,
        }

    if partial_size is None:
        raise core.RelayError(
            f"Частичный удалённый файл {partial} не найден. Не продолжайте передачу вслепую; начните её заново после проверки состояния."
        )

    if phase == "chunk":
        offset = meta.get("offset")
        if not isinstance(offset, int) or offset < 0:
            raise core.RelayError("Некорректное смещение чанка загрузки.")
        if partial_size != offset:
            raise core.RelayError(
                f"Размер частичного удалённого файла изменился: ожидается {offset} байт, фактически {partial_size} байт. "
                "Автоматическое продолжение запрещено."
            )
        if not content:
            raise core.RelayError("Получен пустой чанк загрузки.")
        if offset + len(content) > total_size:
            raise core.RelayError("Чанк загрузки выходит за объявленный размер файла.")
        remote_file = None
        try:
            remote_file = _timed_call(meta, timeout_seconds, lambda: sftp.open(partial, "r+b"))
            # Между проверкой пути и открытием файл могли заменить.
            if _optional_stat_size(sftp, partial, meta, timeout_seconds) != offset:
                raise core.RelayError("Частичный файл изменился перед записью.")
            remote_file.seek(offset)
            _timed_call(meta, timeout_seconds, lambda: remote_file.write(content))
            _timed_call(meta, timeout_seconds, remote_file.flush)
        except core.RelayError:
            raise
        except OSError as exc:
            raise core.RelayError(f"Ошибка при загрузке чанка файла: {exc}") from exc
        finally:
            if remote_file is not None:
                try:
                    remote_file.close()
                except (AttributeError, OSError):
                    pass
        actual_size = _optional_stat_size(sftp, partial, meta, timeout_seconds)
        expected_after = offset + len(content)
        if actual_size != expected_after:
            raise core.RelayError(
                f"После записи чанка размер частичного файла не подтверждён: ожидается {expected_after}, фактически {actual_size}."
            )
        return {
            "ok": True,
            "local_path": meta["local_path"],
            "remote_path": remote_target,
            "partial_path": partial,
            "bytes_uploaded": actual_size,
            "total_bytes": total_size,
        }

    # finish
    if content:
        raise core.RelayError("Финальный запрос загрузки не должен содержать данные.")
    if partial_size != total_size:
        raise core.RelayError(
            f"Финальный размер временного файла не совпадает: ожидается {total_size}, фактически {partial_size}."
        )
    target_exists, _ = _remote_target_state(sftp, remote_target, meta, timeout_seconds)
    if target_exists and not overwrite:
        raise core.RelayError("Удалённый файл появился во время загрузки. Финальная замена не выполнена.")
    if _optional_stat_size(sftp, partial, meta, timeout_seconds) != total_size:
        raise core.RelayError("Частичный файл изменился перед публикацией.")
    try:
        if target_exists:
            try:
                rename = sftp.posix_rename
            except AttributeError as exc:
                raise core.RelayError(
                    "SFTP-сервер не поддерживает безопасную атомарную замену существующего файла. "
                    "Готовый файл не удалён; частичный файл сохранён."
                ) from exc
            try:
                _timed_call(meta, timeout_seconds, lambda: rename(partial, remote_target))
            except OSError as exc:
                raise core.RelayError(
                    "Не удалось безопасно заменить существующий удалённый файл через posix-rename; "
                    "готовый файл не удалён, частичный файл сохранён."
                ) from exc
        else:
            _timed_call(meta, timeout_seconds, lambda: sftp.rename(partial, remote_target))
    except core.RelayError:
        raise
    except OSError as exc:
        raise core.RelayError(f"Не удалось переименовать временный удалённый файл: {exc}") from exc

    _, final_attrs = _remote_target_state(sftp, remote_target, meta, timeout_seconds)
    final_size = getattr(final_attrs, "st_size", None)
    if final_size != total_size:
        raise core.RelayError(
            f"После финального переименования размер удалённого файла неожиданно равен {final_size}, ожидалось {total_size}."
        )
    return {
        "ok": True,
        "local_path": meta["local_path"],
        "remote_path": remote_target,
        "bytes_uploaded": final_size,
        "total_bytes": total_size,
    }
