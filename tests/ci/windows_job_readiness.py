"""Локальная диагностика исполнителя из стандартного каталога текущего пользователя."""

from contextlib import closing
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import ssh_relay_windows_worker as worker


def main():
    result = {"status": "unknown"}
    try:
        if len(sys.argv) == 1 and sys.platform == "win32":
            sid = worker.account()
            path = Path.home() / "ssh_relay_jobs" / "spool" / "jobs.db"
            with closing(sqlite3.connect(path.as_uri() + "?mode=ro", uri=True, timeout=1)) as db:
                db.execute("PRAGMA query_only=ON")
                db.execute("PRAGMA trusted_schema=OFF")
                result = worker.readiness(db, sid)
    except (OSError, ValueError, sqlite3.Error, subprocess.SubprocessError):
        pass
    print(json.dumps(result, allow_nan=False))
    return 2 if result["status"] == "unknown" else 0


if __name__ == "__main__":
    sys.exit(main())
