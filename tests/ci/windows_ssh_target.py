"""Приёмка ssh_relay с настоящим Windows OpenSSH Server через обратный проброс."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import paramiko

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "tests"))
from reverse_ssh_fixture import ReverseSSHFixture

CLI = [sys.executable, str(ROOT / "ssh_relay.py")]
TARGET = "win-target.invalid"
EXPECTED_SHA = os.environ["SSH_RELAY_SOURCE_SHA"]


def fingerprint(key):
    return "SHA256:" + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")


def wait_server(port):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=1):
                return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError("Испытательный Windows OpenSSH Server не открыл локальный порт.")


def verify_windows_jobs(cli, via, generation, env, restart, direct_hosts, port):
    def job(op, name, *args, code=0):
        return json.loads(cli("job", op, "--windows", "--job", name, *args, code=code))

    def ready(previous):
        import sqlite3
        path = Path(env["RELAY_WINDOWS_JOB_SPOOL"]) / "jobs.db"
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if path.exists():
                db = sqlite3.connect(path)
                try:
                    row = db.execute("SELECT epoch,sid,beat FROM worker").fetchone()
                    if row and row[0] != previous and row[2]:
                        assert row[1] == env["RELAY_WINDOWS_JOB_SID"]
                        return row[0]
                except sqlite3.OperationalError:
                    pass
                finally:
                    db.close()
            time.sleep(0.25)
        raise AssertionError("Исполнитель Windows не запустился.")

    # Отдельная консоль имитирует ручной запуск владельцем. Все запросы job идут через relay.
    with paramiko.SSHClient() as console:
        console.load_system_host_keys(str(direct_hosts))
        console.connect("127.0.0.1", port=port, username=env["RELAY_TEST_TARGET_ACCOUNT"],
                        password=env["RELAY_TEST_TARGET_PASSWORD"], look_for_keys=False,
                        allow_agent=False, timeout=10)
        with console.open_sftp() as sftp:
            sftp.mkdir("ssh_relay_jobs")
            with sftp.open("ssh_relay_jobs/job.cmd", "wb") as file:
                file.write(('@echo off\r\n"' + sys.executable + '" -I "' +
                            env["RELAY_WINDOWS_WORKER"] + '" %*\r\n').encode("ascii"))
            with sftp.open("ssh_relay_jobs/gui_console.py", "wb") as file:
                file.write(Path(__file__).with_name("windows_gui_console.py").read_bytes())
            with sftp.open("ssh_relay_jobs/gui_check.cmd", "wb") as file:
                file.write(('@echo off\r\n"' + sys.executable +
                            '" -I "%~dp0gui_console.py"\r\n').encode("ascii"))
        # Успешный SSH-вход не означает наличия рабочего стола в этом сеансе.
        check = json.loads(cli("exec", r".\ssh_relay_jobs\gui_check.cmd", code=2))
        assert check == {"check": "session_zero", "application_started": False}, check
        print("Проверка GUI отклонила сеанс 0 без запуска приложения.", flush=True)
        _, out, err = console.exec_command(r".\ssh_relay_jobs\job.cmd serve --once", timeout=60)
        try:
            manual = ready(None)
        except AssertionError:
            if out.channel.exit_status_ready():
                print(err.read(1024), flush=True)
            raise
        start = job("start", "short", "ok")
        assert start["sid"] == env["RELAY_WINDOWS_JOB_SID"]
        assert job("wait", "short", "--poll-interval", "0.5")["exit_code"] == 0
        assert out.channel.recv_exit_status() == 0, err.read()
    print("Ручной запуск и короткое задание подтверждены.", flush=True)

    subprocess.run(["schtasks.exe", "/Run", "/TN", env["RELAY_WINDOWS_TASK"]], check=True, timeout=10)
    ready(manual)
    assert job("status", "short")["instance"] == start["instance"]
    cli("job", "start", "--windows", "--job", "short", "ok", code=1)
    job("start", "long", "slow")
    cli("job", "wait", "--windows", "--job", "long", "--timeout", "1", code=124)
    assert job("status", "long")["state"] == "running"
    assert job("wait", "long", "--poll-interval", "0.5")["exit_code"] == 0
    assert cli("job", "tail", "--windows", "--job", "long", "--lines", "1").strip() == "done"

    def running(name):
        for _ in range(10):
            info = job("status", name)
            if info["state"] == "running":
                return info
            time.sleep(0.25)
        raise AssertionError(info)

    job("start", "lost", "fail")
    running("lost")
    via.drop_relay_connections()
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        status = subprocess.run([*CLI, "status", "--json"], env=env, capture_output=True,
                                text=True, encoding="utf-8", timeout=8)
        if status.returncode == 0:
            current = json.loads(status.stdout)["verified_identity"]["connection_generation"]
            if current > generation:
                break
        time.sleep(0.15)
    else:
        raise AssertionError("Relay не восстановил SSH после обрыва.")
    assert job("wait", "lost", "--poll-interval", "0.5", code=7)["exit_code"] == 7
    job("start", "cancel", "longer")
    instance = running("cancel")["instance"]
    cli("job", "stop", "--windows", "--job", "cancel", "--confirm-stop", "0" * 32, code=1)
    restart()
    assert running("cancel")["instance"] == instance
    job("start", "next", "ok")
    assert job("stop", "cancel", "--confirm-stop", instance)["cancel_requested"]
    assert job("wait", "cancel", code=1)["state"] == "stopped"
    assert job("wait", "next")["exit_code"] == 0
    print(json.dumps({"scheduled_worker": {"exit_codes": [0, 7], "same_user": True, "timeout": True,
                                           "ssh_generation_changed": True, "daemon_restart": True,
                                           "targeted_stop": True}}), flush=True)


def verify_route(root, port):
    via_key = paramiko.RSAKey.generate(2048)
    algorithm, encoded, *_ = Path(os.environ["RELAY_TEST_TARGET_HOSTKEY"]).read_text().split()
    target_key = paramiko.PKey.from_type_string(algorithm, base64.b64decode(encoded))
    via_hosts = root / "via_hosts"
    target_hosts = root / "target_hosts"
    target_hosts.write_text(f"{TARGET} {algorithm} {encoded}\n", encoding="ascii")
    # Первый вход создаёт профиль новой учётной записи. Проверяем, что
    # штатная служба готова выполнить команду даже без обратного маршрута.
    direct_hosts = root / "direct_hosts"
    direct_hosts.write_text(f"[127.0.0.1]:{port} {algorithm} {encoded}\n", encoding="ascii")
    with paramiko.SSHClient() as direct:
        direct.load_system_host_keys(str(direct_hosts))
        direct.connect("127.0.0.1", port=port, username=os.environ["RELAY_TEST_TARGET_ACCOUNT"],
                       password=os.environ["RELAY_TEST_TARGET_PASSWORD"], look_for_keys=False,
                       allow_agent=False, timeout=10)
        _, stdout, stderr = direct.exec_command("cmd.exe /d /c echo ssh-relay-ready", timeout=60)
        output = stdout.read()
        assert stdout.channel.recv_exit_status() == 0, stderr.read()
        assert b"ssh-relay-ready" in output, output
    print("Windows OpenSSH принял контрольную команду после создания профиля.", flush=True)
    via = ReverseSSHFixture(via_key, port)
    state = root / "state"
    env = {**os.environ, "LOCALAPPDATA": str(state), "SSH_RELAY_DIAGNOSTIC_LOG": str(root / "identity.log"),
           "PYTHONIOENCODING": "utf-8"}

    def cli(*args, code=0):
        result = subprocess.run([*CLI, *map(str, args)], env=env, capture_output=True,
                                text=True, encoding="utf-8", timeout=30)
        if result.returncode != code:
            raise AssertionError((args[0], result.returncode, result.stdout, result.stderr))
        return result.stdout

    relay = None
    try:
        via.start(via_hosts)
        daemon_args = ["daemon", "--host", TARGET, "--user", os.environ["RELAY_TEST_TARGET_ACCOUNT"],
                       "--known-hosts", str(target_hosts), "--via-host", "127.0.0.1", "--via-port",
                       str(via.port), "--via-user", "via-user", "--via-known-hosts", str(via_hosts),
                       "--via-target-port", str(via.forward_port)]
        launcher = ("import getpass, os, ssh_relay; "
                    "getpass.getpass = lambda prompt: 'via-test-password' if 'посредника' in prompt "
                    "else os.environ['RELAY_TEST_TARGET_PASSWORD']; raise SystemExit(ssh_relay.main())")
        session_file = state / "ssh_relay" / "sessions" / "default.json"
        for hosts in (target_hosts, via_hosts):
            original = hosts.read_text()
            hosts.write_text("", encoding="ascii")
            try:
                rejected = subprocess.run([sys.executable, "-c", launcher, *daemon_args],
                                          cwd=ROOT, env=env, capture_output=True, timeout=20)
                assert rejected.returncode == 1, rejected.stderr
                assert not session_file.exists()
            finally:
                hosts.write_text(original, encoding="ascii")

        relay = subprocess.Popen([sys.executable, "-c", launcher, *daemon_args], cwd=ROOT, env=env,
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8")
        deadline = time.monotonic() + 12
        while not session_file.exists() and relay.poll() is None and time.monotonic() < deadline:
            time.sleep(0.05)
        if not session_file.exists():
            raise RuntimeError("Демон не открыл проверенный маршрут.")
        status = json.loads(cli("status", "--json"))
        assert status["operation_status"] == "succeeded", status
        assert status["verified_identity"]["daemon_source_sha"] == EXPECTED_SHA
        assert status["verified_identity"]["remote_host_key_sha256"] == fingerprint(target_key)
        assert status["verified_intermediate_identity"]["remote_host_key_sha256"] == fingerprint(via_key)
        assert fingerprint(target_key) != fingerprint(via_key)
        assert status["verified_identity"]["remote_host"] == TARGET
        assert "ssh-relay-win" in cli("exec", "cmd.exe /d /c echo ssh-relay-win")
        cli("exec", "cmd.exe /d /c exit /b 7", code=7)

        source, destination = root / "source.bin", root / "destination.bin"
        source.write_bytes(bytes(range(256)) * 33)
        cli("upload", source, "ssh-relay-57.bin")
        cli("download", "ssh-relay-57.bin", destination)
        digest = hashlib.sha256(source.read_bytes()).hexdigest()
        assert digest == hashlib.sha256(destination.read_bytes()).hexdigest()
        cli("exec", "cmd.exe /d /c del ssh-relay-57.bin")
        cli("exec", "cmd.exe /d /c if exist ssh-relay-57.bin exit /b 9")
        # SFTP на стенде доступен. Явно проверяем выбор exec без запроса подсистемы.
        remote = r"relay76\Данные & %TEMP% (проверка).bin"
        source.write_bytes(bytes(range(256)) * 4097 + b"\x00\x1a\xff")
        assert "exec-stream" in cli("upload", "--windows", "--create-dirs", source, remote)
        cli("upload", "--windows", source, remote, code=1)
        assert "exec-stream" in cli("download", "--windows", "--overwrite", remote, destination)
        assert source.read_bytes() == destination.read_bytes()
        destination.unlink()
        part = destination.with_name("." + destination.name + ".ssh-relay.part")
        part.write_bytes(source.read_bytes()[:113])
        cli("download", "--windows", "--resume", remote, destination)
        assert not part.exists() and source.read_bytes() == destination.read_bytes()
        print("Windows exec-stream: двоичный файл, обратный проброс и докачка подтверждены.", flush=True)
        saved = root / "скачано"
        saved.mkdir()
        cli("upload", "--windows", source, "relay76")
        cli("download", "--windows", r"relay76\source.bin", saved)
        assert (saved / source.name).read_bytes() == source.read_bytes()
        print("Папки назначения через обратный проброс без SFTP проверены.", flush=True)
        if os.environ.get("RELAY_WINDOWS_JOB_PROBE") == "1":
            generation = status["verified_identity"]["connection_generation"]
            def restart():
                nonlocal relay
                cli("stop")
                relay.wait(timeout=10)
                assert not session_file.exists()
                relay = subprocess.Popen([sys.executable, "-c", launcher, *daemon_args], cwd=ROOT, env=env,
                                         stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding="utf-8")
                deadline = time.monotonic() + 15
                while not session_file.exists() and relay.poll() is None and time.monotonic() < deadline:
                    time.sleep(0.1)
                new = json.loads(cli("status", "--json"))["verified_identity"]
                assert new["daemon_instance_id"] != status["verified_identity"]["daemon_instance_id"]
                assert new["remote_host_key_sha256"] == fingerprint(target_key)
                assert new["remote_user"] == status["verified_identity"]["remote_user"]

            verify_windows_jobs(cli, via, generation, env, restart, direct_hosts, port)
        cli("stop")
        relay.wait(timeout=10)
        assert not session_file.exists()
        assert via.reverse_client.get_transport().is_active()
        print(json.dumps({"source_sha": EXPECTED_SHA, "version": cli("--version").strip(), "exit_codes": [0, 7],
                          "target_host_key_sha256": fingerprint(target_key), "via_host_key_sha256": fingerprint(via_key),
                          "download_sha256": digest, "unknown_host_keys_rejected": 2,
                          "session_removed": True, "reverse_forward_still_active": True}, ensure_ascii=False))
    finally:
        if relay is not None:
            if relay.poll() is None:
                relay.terminate()
            stdout, stderr = relay.communicate(timeout=10)
            if relay.returncode != 0:
                print(stdout + stderr, file=sys.stderr)
        via.stop()


if __name__ == "__main__":
    port = int(os.environ["RELAY_TEST_TARGET_PORT"])
    wait_server(port)
    with tempfile.TemporaryDirectory(prefix="relay57-") as tmp:
        verify_route(Path(tmp), port)
