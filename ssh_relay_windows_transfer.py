"""Одна операция Python на конечном узле Windows. Ввод и вывод строго двоичные."""

import hashlib
import json
import ntpath
import os
import re
import stat
import sys
import time
from pathlib import Path, PureWindowsPath


def check(condition, code=11):
    if not condition:
        raise SystemExit(code)


def reserved(part):
    if hasattr(ntpath, "isreserved"):
        return ntpath.isreserved(part)
    return PureWindowsPath(part).is_reserved()


def valid_filename(part):
    return bool(part and not part.endswith((" ", "."))
                and not re.search(r'[\x00-\x1f<>:"/\\|?*]', part)
                and not reserved(part))


def checked_path(name):
    # Не допускаем UNC, пространства устройств, потоки NTFS и пути вида C:имя.
    name = name.replace("\\", "/")
    check(not name.startswith("/") and not name.endswith("/"))
    relative = re.sub(r"^[A-Za-z]:/", "", name)
    for part in relative.split("/"):
        check(part == "." or valid_filename(part))
    check(relative.split("/")[-1] not in ("", "."))
    path = Path(name)
    for parent in reversed(path.parents):
        inspect_path(parent, directory=True)
    return path


def inspect_path(path, directory=False, *, allow_directory=False):
    try:
        info = path.lstat()
    except FileNotFoundError:
        return None
    check(not (getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT))
    if directory or (allow_directory and stat.S_ISDIR(info.st_mode)):
        check(stat.S_ISDIR(info.st_mode))
    else:
        check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1)
    return info


def check_time(deadline):
    check(time.monotonic() < deadline, 19)


def digest(stream, length, deadline):
    result = hashlib.sha256()
    while length:
        check_time(deadline)
        block = stream.read(min(length, 1024 * 1024))
        check(block, 13)
        result.update(block)
        length -= len(block)
    check_time(deadline)
    return result.hexdigest()


def download(path, req, deadline):
    info = inspect_path(path)
    check(info is not None, 15)
    size, mtime = info.st_size, info.st_mtime_ns
    offset = req["offset"]
    check(size <= req["limit_bytes"], 16)
    check(0 <= offset <= size, 13)
    with path.open("rb") as stream:
        check(os.path.samestat(info, os.fstat(stream.fileno())), 13)
        if req["phase"] == "probe":
            checksum = digest(stream, offset, deadline)
            result = f"{size} {mtime} {checksum}\n".encode("ascii")
        else:
            check((size, mtime) == (req["expected_size"], req["expected_mtime"]), 13)
            stream.seek(offset)
            result = stream.read(min(size - offset, 1024 * 1024))
        after = os.fstat(stream.fileno())
        check((size, mtime) == (after.st_size, after.st_mtime_ns), 13)
        return result


def upload(path, req, data, deadline):
    part = path.with_name(f".{path.name}.ssh-relay.part")
    target = inspect_path(path, allow_directory=req["phase"] == "probe")
    if target and stat.S_ISDIR(target.st_mode):
        return b"D\n"
    info = inspect_path(part)
    phase, offset, total = req["phase"], req["offset"], req["total_size"]
    if phase == "probe":
        length = "-" if info is None else info.st_size
        return f"{int(target is not None)} {length} {int(path.parent.is_dir())}\n".encode("ascii")
    check(target is None or req["overwrite"], 12)
    if phase == "begin" and not req["resume"]:
        if req["create_dirs"]:
            path.parent.mkdir(parents=True, exist_ok=True)
        if info is not None and req["discard_partial"]:
            part.unlink()
        with part.open("xb"):
            return b"0\n"

    check(info is not None and info.st_size == offset <= total, 13)
    with part.open("r+b") as stream:
        current = os.fstat(stream.fileno())
        check(os.path.samestat(info, current) and current.st_nlink == 1 and current.st_size == offset, 13)
        if phase == "chunk":
            check(0 < len(data) <= min(1024 * 1024, total - offset), 13)
            stream.seek(offset)
            stream.write(data)
            stream.flush()
            offset += len(data)
        else:
            check(digest(stream, offset, deadline) == req["sha256"], 14)
        check(os.fstat(stream.fileno()).st_size == offset, 13)
        if phase == "finish":
            check(offset == total, 13)
            os.fsync(stream.fileno())
    if phase == "finish":
        # В Windows rename отказывает при существующем назначении.
        check(os.path.samestat(info, part.lstat()), 13)
        check_time(deadline)
        if req["overwrite"]:
            os.replace(part, path)
        else:
            os.rename(part, path)
    return f"{offset}\n".encode("ascii")


def main():
    check(sys.version_info >= (3, 12), 17)
    started = time.monotonic()
    raw = sys.stdin.buffer
    req = json.loads(raw.readline(65536))
    deadline = started + req["timeout"]
    path = checked_path(req["path"])
    length = req["length"]
    check(0 <= length <= 1024 * 1024, 13)
    data = raw.read(length)
    check(len(data) == length, 13)
    check_time(deadline)
    if req["kind"] == "download":
        result = download(path, req, deadline)
    else:
        result = upload(path, req, data, deadline)
    sys.stdout.buffer.write(result)


if __name__ == "__main__":
    try:
        main()
    except FileExistsError:
        raise SystemExit(12)
    except OSError:
        raise SystemExit(18)
