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


def probe_windows_job(cli, via, generation):
    lines = Path(__file__).with_name("windows_job_probe.ps1").read_text(encoding="utf-8").splitlines()
    script = "\n".join(line.strip() for line in lines if not line.lstrip().startswith("#"))
    def invoke(mode):
        text = f"$Mode = '{mode}'\n" + script
        command = base64.b64encode(text.encode("utf-16le")).decode("ascii")
        return cli("exec", f"powershell.exe -NoProfile -NonInteractive -EncodedCommand {command}")

    def observe():
        deadline = time.monotonic() + 12
        while True:
            outcome = json.loads(invoke("observe"))
            if outcome["process_receipt"] == "exit=7" or time.monotonic() >= deadline:
                return outcome
            time.sleep(0.25)

    try:
        control_start = json.loads(invoke("start"))
        if not control_start["started"]:
            print(json.dumps({"windows_job_probe": control_start}, ensure_ascii=False))
            return
        control = observe()
        if control["process_receipt"] != "exit=7":
            print(json.dumps({"windows_job_probe": control_start, "without_disconnect": control},
                             ensure_ascii=False), flush=True)
            return
        invoke("cleanup")

        start = json.loads(invoke("start"))
        assert start["started"] and start["method"] == control_start["method"], (control_start, start)
        via.drop_relay_connections()
        deadline = time.monotonic() + 25
        while time.monotonic() < deadline:
            try:
                identity = json.loads(cli("status", "--json"))["verified_identity"]
                if identity["connection_generation"] > generation:
                    break
            except AssertionError:
                pass
            time.sleep(0.15)
        else:
            raise RuntimeError("SSH-сеанс после прерывания не восстановился.")

        print(json.dumps({"windows_job_probe": start, "without_disconnect": control,
                          "after_reconnect": observe()}, ensure_ascii=False), flush=True)
    finally:
        invoke("cleanup")


def verify_scheduled_worker(cli, via, generation, env, restart):
    spool = os.environ["RELAY_WINDOWS_JOB_SPOOL"]
    sid = os.environ["RELAY_WINDOWS_JOB_SID"]

    def ps(command):
        encoded = base64.b64encode(command.encode("utf-16le")).decode("ascii")
        return cli("exec", f"powershell.exe -NoProfile -NonInteractive -EncodedCommand {encoded}")

    def path(name):
        return "'" + str(Path(spool, name)).replace("'", "''") + "'"

    def read_receipt(name):
        receipt = path(name + ".json")
        result = ps(f"if (Test-Path -LiteralPath {receipt}) {{ Get-Content -LiteralPath {receipt} -Raw }}")
        return json.loads(result) if result.strip() else None

    def wait_receipt(name, condition, seconds=25):
        deadline = time.monotonic() + seconds
        while time.monotonic() < deadline:
            receipt = read_receipt(name)
            if receipt and condition(receipt):
                assert receipt["sid"] == sid, receipt
                return receipt
            time.sleep(0.2)
        raise AssertionError(f"Исполнитель Планировщика не подтвердил состояние задания {name}.")

    def submit(name):
        ps(f"New-Item -ItemType File -Path {path(name + '.request')} -ErrorAction Stop | Out-Null")

    wait_receipt("ready", lambda entry: True, seconds=45)
    submit("ok")
    short = wait_receipt("ok", lambda entry: entry["state"] == "completed")
    assert short["exit_code"] == 0, short

    submit("fail")
    wait_receipt("fail", lambda entry: entry["state"] == "running")
    via.drop_relay_connections()
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        status = subprocess.run(
            [*CLI, "status", "--json"], env=env, capture_output=True,
            text=True, encoding="utf-8", timeout=8,
        )
        if status.returncode == 0:
            current = json.loads(status.stdout)["verified_identity"]["connection_generation"]
            if current > generation:
                break
        time.sleep(0.15)
    else:
        raise AssertionError("Relay не восстановил SSH после обрыва.")

    interrupted = wait_receipt("fail", lambda entry: entry["state"] == "completed")
    assert interrupted["exit_code"] == 7, interrupted
    # Повторный запуск локального daemon не выдаёт нового разрешения на старт.
    submit("cancel")
    running = wait_receipt("cancel", lambda entry: entry["state"] == "running")
    instance = running["instance"]
    assert len(instance) == 32 and all(ch in "0123456789abcdef" for ch in instance)
    submit("stop-invalid")
    restart()
    restored = wait_receipt("cancel", lambda entry: True)
    assert restored["state"] == "running" and restored["instance"] == instance
    submit("stop-" + instance)
    stopped = wait_receipt("cancel", lambda entry: entry["state"] == "stopped")
    assert stopped["instance"] == instance and stopped["other_alive"] is True
    print(json.dumps({"scheduled_worker": {"exit_codes": [0, 7], "same_user": True,
                                           "ssh_generation_changed": True, "daemon_restart": True, "targeted_stop": True}}, ensure_ascii=False), flush=True)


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

            verify_scheduled_worker(cli, via, generation, env, restart)
            probe_windows_job(cli, via, json.loads(cli("status", "--json"))["verified_identity"]["connection_generation"])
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
