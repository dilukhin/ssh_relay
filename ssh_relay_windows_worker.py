"""Локальный исполнитель Windows. Нужна только стандартная библиотека Python."""

from __future__ import annotations

import base64
import csv
import ctypes
import hashlib
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import threading
import time
import uuid

VERSION = 1
LIMIT = 256 * 1024
ROOT = Path(__file__).resolve().parent
NAME = re.compile(r"[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,63}")
ACTIVE = ("queued", "starting", "running")


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode("ascii")).hexdigest()


def account():
    if os.name != "nt" or ctypes.windll.shell32.IsUserAnAdmin():
        raise ValueError("Нужна обычная учётная запись Windows без повышения прав.")
    data = subprocess.check_output(
        [str(Path(os.environ["SystemRoot"]) / "System32" / "whoami.exe"), "/user", "/fo", "csv", "/nh"],
        timeout=5,
    )
    sid = next(csv.reader([data.decode("ascii", "replace").strip()]))[-1]
    if not re.fullmatch(r"S-1-5-21-(?:\d+-){3}\d+", sid):
        raise ValueError("Требуется учётная запись пользователя.")
    return sid


def catalog(path):
    recipes = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(recipes, dict) or not recipes:
        raise ValueError("Нужен список разрешённых программ.")
    for name, argv in recipes.items():
        if (not NAME.fullmatch(name) or not isinstance(argv, list) or not argv
                or not all(isinstance(s, str) and "\0" not in s for s in argv)):
            raise ValueError("Проверьте имя и аргументы программы.")
        exe = Path(argv[0])
        if (not exe.is_absolute() or exe.suffix.lower() != ".exe"
                or argv[0].startswith(("\\", "/")) or not exe.is_file()):
            raise ValueError("Нужен полный путь к локальному файлу .exe.")
    return recipes


def initialize(db, sid, epoch, recipes, *, started=None):
    if started is None:
        started = time.time()
    with db:
        db.execute("CREATE TABLE IF NOT EXISTS worker (id INTEGER PRIMARY KEY, sid, epoch, beat, recipes)")
        db.execute("""CREATE TABLE IF NOT EXISTS jobs (
            name TEXT PRIMARY KEY, target, sid, instance, recipe, command_sha256, epoch,
            state, exit_code, cancel DEFAULT 0, log BLOB DEFAULT X'')""")
        db.execute("CREATE INDEX IF NOT EXISTS by_state ON jobs(state)")
        db.execute("""CREATE TABLE IF NOT EXISTS worker_timing (
            id INTEGER PRIMARY KEY, epoch TEXT NOT NULL, started REAL NOT NULL, ready REAL NOT NULL)""")
        old = db.execute("SELECT sid FROM worker").fetchone()
        if old and old[0] != sid:
            raise ValueError("Изменился владелец очереди.")
        # После сбоя исход старых заданий неизвестен. Не подбираем процесс по PID.
        db.execute("UPDATE jobs SET state='unknown' WHERE state IN ('queued','starting','running')")
        db.execute("INSERT OR REPLACE INTO worker VALUES (1,?,?,?,?)",
                   (sid, epoch, time.time(), json.dumps({k: digest(v) for k, v in recipes.items()})))

    # Очередь уже доступна другим соединениям. При сбое между фиксациями
    # старое время нельзя приписать новому процессу, так как epoch изменился.
    with db:
        db.execute("INSERT OR REPLACE INTO worker_timing VALUES (1,?,?,?)",
                   (epoch, started, time.time()))


def readiness(db, sid):
    """Только локальная диагностика последнего запуска без имён, SID и содержимого очереди."""
    unknown = {"status": "unknown"}
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='worker_timing'").fetchone():
        return unknown
    row = db.execute("""SELECT t.started,t.ready,w.beat FROM worker w
        JOIN worker_timing t ON t.id=w.id AND t.epoch=w.epoch
        WHERE w.id=1 AND w.sid=?""", (sid,)).fetchone()
    if not row:
        return unknown
    started, ready, beat = row
    now = time.time()
    if (any(type(x) not in (int, float) for x in row) or not 0 < started <= ready <= now
            or not (beat == 0 or started <= beat <= now)):
        return unknown
    status = "stopped" if not beat else ("recent" if now - beat < 10 else "stale")
    return {"status": status, "started_unix": started, "ready_unix": ready,
            "last_beat_unix": beat or None}


def request(db, sid, msg):
    name, target, op = msg["name"], msg["target"], msg["op"]
    if (msg["version"] != VERSION or not NAME.fullmatch(name)
            or not re.fullmatch("[0-9a-f]{64}", target)):
        raise ValueError("Неверный запрос.")
    with db:
        db.execute("BEGIN IMMEDIATE")
        worker = db.execute("SELECT * FROM worker WHERE id=1 AND sid=?", (sid,)).fetchone()
        if not worker:
            return {"error": "owner"}
        epoch = worker["epoch"]
        alive = 0 <= time.time() - worker["beat"] < 10
        row = db.execute("SELECT * FROM jobs WHERE name=?", (name,)).fetchone()
        if row and (row["target"] != target or row["sid"] != sid):
            return {"error": "owner"}
        if op in ("probe", "start"):
            if row:
                return {"error": "exists"}
            if not alive:
                return {"error": "offline"}
            sha = json.loads(worker["recipes"]).get(msg["recipe"])
            if not sha:
                return {"error": "recipe"}
            if op == "probe":
                return {"epoch": epoch, "command_sha256": sha}
            if msg["epoch"] != epoch or msg["command_sha256"] != sha:
                return {"error": "changed"}
            db.execute("""INSERT INTO jobs
                (name,target,sid,instance,recipe,command_sha256,epoch,state)
                VALUES (?,?,?,?,?,?,?,'queued')""",
                       (name, target, sid, uuid.uuid4().hex, msg["recipe"], sha, epoch))
            row = db.execute("SELECT * FROM jobs WHERE name=?", (name,)).fetchone()
        if not row:
            return {"error": "absent"}
        result = {k: row[k] for k in ("name", "target", "sid", "instance", "recipe",
                                      "command_sha256", "state", "exit_code")}
        if row["state"] in ACTIVE and (not alive or epoch != row["epoch"]):
            result["state"] = "unknown"
        if op == "stop":
            if result["state"] not in ACTIVE or msg["instance"] != row["instance"]:
                return {"error": "mismatch"}
            if row["state"] == "queued":
                db.execute("UPDATE jobs SET state='not_started',cancel=1 WHERE name=?", (name,))
                result["state"] = "not_started"
            else:
                db.execute("UPDATE jobs SET cancel=1 WHERE name=?", (name,))
            result["cancel_requested"] = True
        elif op == "tail":
            size, lines = msg["size"], msg["lines"]
            if not (1 <= size <= LIMIT and 1 <= lines <= 1000):
                raise ValueError("Превышен размер журнала.")
            tail = b"".join(row["log"][-size:].splitlines(keepends=True)[-lines:])
            result["tail"] = base64.b64encode(tail).decode("ascii")
        elif op not in ("status", "start"):
            raise ValueError("Неизвестная операция.")
        return result


def execute(db, row, argv):
    name = row["name"]
    with db:
        changed = db.execute("""UPDATE jobs SET state='starting'
            WHERE name=? AND state='queued' AND cancel=0 AND command_sha256=?""",
                             (name, digest(argv))).rowcount
        if not changed:
            db.execute("UPDATE jobs SET state='not_started' WHERE name=?", (name,))
            return
    try:
        proc = subprocess.Popen(argv, cwd=ROOT, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, shell=False)
    except (OSError, ValueError):
        with db:
            db.execute("UPDATE jobs SET state='not_started' WHERE name=?", (name,))
        return

    with db:
        db.execute("UPDATE jobs SET state='running' WHERE name=?", (name,))
    log = bytearray()
    lock = threading.Lock()

    def drain():
        with proc.stdout:
            while chunk := proc.stdout.read1(16384):
                with lock:
                    log.extend(chunk)
                    del log[:-LIMIT]

    reader = threading.Thread(target=drain, daemon=True)
    reader.start()
    stopped = False
    last_beat = 0
    saved = b""
    while proc.poll() is None:
        with lock:
            snapshot = bytes(log)
        with db:
            if time.monotonic() - last_beat >= 2:
                db.execute("UPDATE worker SET beat=?", (time.time(),))
                last_beat = time.monotonic()
            if snapshot != saved:
                db.execute("UPDATE jobs SET log=? WHERE name=?", (snapshot, name))
                saved = snapshot
            cancel = db.execute("SELECT cancel FROM jobs WHERE name=?", (name,)).fetchone()[0]
        if cancel and not stopped and proc.poll() is None:
            # Используем только дескриптор, полученный при собственном запуске.
            proc.terminate()
            stopped = True
        time.sleep(0.25)
    reader.join(timeout=2)
    with lock, db:
        db.execute("UPDATE jobs SET state=?,exit_code=?,log=? WHERE name=?",
                   ("stopped" if stopped else "completed", proc.returncode, bytes(log), name))


def serve(db, sid, once):
    import msvcrt

    started = time.time()
    recipes = catalog(ROOT / "jobs.json")
    epoch = uuid.uuid4().hex
    with (ROOT / "spool" / "worker.lock").open("a+b") as guard:
        guard.seek(0)
        msvcrt.locking(guard.fileno(), msvcrt.LK_NBLCK, 1)
        initialize(db, sid, epoch, recipes, started=started)
        if sys.stdout and sys.stdout.isatty():
            print("Исполнитель Windows готов принимать задания.", flush=True)
        last_beat = time.monotonic()
        try:
            while True:
                with db:
                    if time.monotonic() - last_beat >= 2:
                        db.execute("UPDATE worker SET beat=?", (time.time(),))
                        last_beat = time.monotonic()
                    row = db.execute("""SELECT * FROM jobs WHERE state='queued' AND epoch=?
                                        ORDER BY rowid LIMIT 1""", (epoch,)).fetchone()
                if row:
                    execute(db, row, recipes[row["recipe"]])
                    if once:
                        return
                else:
                    time.sleep(0.5)
        finally:
            with db:
                db.execute("UPDATE worker SET beat=0")


def main(args):
    sid = account()
    path = ROOT / "spool" / "jobs.db"
    serving = args in (["serve"], ["serve", "--once"])
    db = sqlite3.connect(path.as_uri() + ("?mode=rwc" if serving else "?mode=rw"), uri=True)
    db.row_factory = sqlite3.Row
    try:
        if serving:
            serve(db, sid, len(args) == 2)
        elif len(args) == 1 and re.fullmatch("[0-9a-f]{2,4096}", args[0]):
            msg = json.loads(bytes.fromhex(args[0]))
            print(json.dumps({"version": VERSION, **request(db, sid, msg)}))
        else:
            raise ValueError("Ожидается serve или запрос relay.")
    finally:
        db.close()


if __name__ == "__main__":
    try:
        main(sys.argv[1:])
    except KeyboardInterrupt:
        sys.exit("Исполнитель остановлен. Проверьте незавершённые задания.")
    except (OSError, ValueError, TypeError, KeyError, sqlite3.Error, subprocess.SubprocessError):
        sys.exit("Проверьте права обычного пользователя Windows, каталог spool, jobs.json и запуск исполнителя.")
