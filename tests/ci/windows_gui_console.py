"""Приёмка #61. Только текущий процесс Windows и одно контрольное окно."""

from __future__ import annotations

import argparse
import ctypes as c
from dataclasses import dataclass
import hashlib
import json
import os
import sys
import time
import secrets


@dataclass(frozen=True)
class Console:
    session: int
    sid_hash: str
    authentication: int
    console: int
    protocol: int
    state: int
    flags: int
    elevated: bool

    def refusal(self):
        if self.session == 0:
            return "session_zero"
        if self.elevated:
            return "elevated"
        if self.console in (0, 0xFFFFFFFF) or self.session != self.console or self.protocol != 0:
            return "not_console"
        if self.state != 0 or self.flags != 1 or not self.authentication:
            return "locked_or_inactive"
        return None


class SessionInfo(c.Structure):
    # Начало WTSINFOEXW для 64-разрядной Windows. Объединение выровнено на 8 байт.
    _fields_ = [("level", c.c_uint32), ("padding", c.c_uint32), ("session", c.c_uint32),
                ("state", c.c_int32), ("flags", c.c_int32)]


def query(session, kind, structure):
    wts = c.WinDLL("wtsapi32", use_last_error=True)
    pointer, size = c.c_void_p(), c.c_uint32()
    if not wts.WTSQuerySessionInformationW(None, session, kind, c.byref(pointer), c.byref(size)):
        raise c.WinError(c.get_last_error())
    try:
        if not pointer.value or size.value < c.sizeof(structure):
            raise ValueError
        return structure.from_buffer_copy(c.string_at(pointer, c.sizeof(structure)))
    finally:
        wts.WTSFreeMemory(pointer)


def process_session():
    if os.name != "nt":
        raise ValueError
    kernel = c.WinDLL("kernel32", use_last_error=True)
    session = c.c_uint32()
    if not kernel.ProcessIdToSessionId(os.getpid(), c.byref(session)):
        raise c.WinError(c.get_last_error())
    return session.value


def snapshot():
    if os.name != "nt" or sys.getwindowsversion().major < 10 or c.sizeof(c.c_void_p) != 8:
        raise ValueError
    kernel = c.WinDLL("kernel32", use_last_error=True)
    security = c.WinDLL("advapi32", use_last_error=True)
    kernel.WTSGetActiveConsoleSessionId.restype = c.c_uint32
    handle = c.c_void_p()
    if not security.OpenProcessToken(c.c_void_p(-1), 8, c.byref(handle)):
        raise c.WinError(c.get_last_error())

    def token(kind, minimum):
        size = c.c_uint32()
        # TokenElevation требует точного размера TOKEN_ELEVATION (один DWORD).
        # Для SID и статистики сначала спрашиваем Windows о необходимом объёме.
        if kind in (12, 20):
            size.value = 4
        else:
            security.GetTokenInformation(handle, kind, None, 0, c.byref(size))
            if c.get_last_error() != 122 or not minimum <= size.value <= 65536:
                raise ValueError("Размер данных маркера не подтверждён.")
        buf = c.create_string_buffer(size.value)
        if not security.GetTokenInformation(handle, kind, buf, len(buf), c.byref(size)):
            raise c.WinError(c.get_last_error())
        if not minimum <= size.value <= len(buf):
            raise ValueError
        return buf

    try:
        user = token(1, 16)
        sid = c.c_void_p.from_buffer_copy(user)
        if not sid.value or not security.IsValidSid(sid):
            raise ValueError
        sid_hash = hashlib.sha256(c.string_at(sid, security.GetLengthSid(sid))).hexdigest()
        auth = c.c_uint64.from_buffer_copy(token(10, 16), 8).value
        session = c.c_uint32.from_buffer_copy(token(12, 4)).value
        elevated = bool(c.c_uint32.from_buffer_copy(token(20, 4)).value)
    finally:
        kernel.CloseHandle(handle)

    if session != process_session():
        raise ValueError("Сеансы процесса и маркера доступа различаются.")
    console = kernel.WTSGetActiveConsoleSessionId()
    protocol = state = flags = -1
    if session and session == console:
        protocol = query(session, 16, c.c_uint16).value
        info = query(session, 25, SessionInfo)
        if info.level != 1 or info.session != session:
            raise ValueError
        state, flags = info.state, info.flags
    return Console(session, sid_hash, auth, console, protocol, state, flags, elevated)


def show_reference(marker):
    print("Сравните число в окне с числом ниже. Запоминать его не нужно.", file=sys.stderr)
    print(f"\n    Код в консоли     {marker}\n", file=sys.stderr, flush=True)


def demo(read, ask, clock=time.monotonic, show=show_reference):
    before = read()
    refusal = before.refusal()
    if refusal:
        return refusal
    marker = f"{secrets.randbelow(10000):04d}"
    show(marker)
    if read() != before:
        return "context_changed"
    deadline = clock() + 60
    answer = ask(marker)
    if read() != before:
        return "context_changed"
    if clock() >= deadline:
        return "expired"
    # Ошибка вызова Windows или неизвестный ответ не означают отказ владельца.
    return {6: "owner_confirmed", 7: "code_mismatch", 2: "cancelled"}.get(answer, "unverified")


def prompt(marker):
    message = (f"Код в окне     {marker}\n\n"
               "Сравните с числом в консоли. Если нужно, сдвиньте это окно.\n"
               "Ответьте в течение 60 секунд.\n\n"
               "Да — числа совпадают.\nНет — числа разные.\n"
               "Отмена — сравнить не удалось.\n\n"
               "Это проверка видимости. Запуск программ не разрешается.")
    box = c.WinDLL("user32", use_last_error=True).MessageBoxW
    box.argtypes = [c.c_void_p, c.c_wchar_p, c.c_wchar_p, c.c_uint]
    box.restype = c.c_int
    # Да / Нет / Отмена. По умолчанию выбрана третья кнопка.
    return box(None, message, "ssh_relay — совпадают ли числа?", 0x00000003 | 0x00000200)


def run_demo():
    if not (sys.stdin.isatty() and sys.stderr.isatty()):
        return "no_local_console"
    return demo(snapshot, prompt)


def main():
    parser = argparse.ArgumentParser(description="Проверить собственный сеанс Windows без запуска программ.")
    parser.add_argument("--demo", action="store_true", help="Предложить локальную проверку контрольного окна.")
    args = parser.parse_args()
    try:
        if process_session() == 0:
            result = "session_zero"
        elif args.demo:
            result = run_demo()
        else:
            result = snapshot().refusal() or "eligible"
    except (OSError, ValueError, AttributeError):
        result = "unverified"
    print(json.dumps({"check": result, "application_started": False}))
    return 0 if result in ("eligible", "owner_confirmed") else 2


if __name__ == "__main__":
    sys.exit(main())
