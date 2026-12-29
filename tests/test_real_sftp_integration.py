#!/usr/bin/env python3
"""Интеграционные тесты upload/download через настоящий loopback SFTP."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import threading
import unittest
from pathlib import Path
from unittest.mock import patch

import paramiko

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parent))

import ssh_relay_core as core
from localhost_ssh_server import LoopbackSSHServer, _RelayTestServer, _RootedSFTPServer
from reverse_ssh_fixture import ReverseSSHFixture
import ssh_relay_transfers as transfers


ROOT = Path(__file__).resolve().parents[1]
DAEMON_RUNNER = Path(__file__).with_name("daemon_real_ssh_runner.py")
PASSWORD = "relay-test-password"
SESSION_NAME = "ci-real-ssh"


class RealSFTPIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.host_key = paramiko.RSAKey.generate(2048)

    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.state = self.root / "state"
        self.remote_root = self.root / "remote"
        self.local_root = self.root / "local"
        self.state.mkdir()
        self.local_root.mkdir()
        self.known_hosts = self.root / "known_hosts"

        self.server = LoopbackSSHServer(
            self.host_key,
            password=PASSWORD,
            sftp_root=self.remote_root,
        )
        self.server.start()
        self.server.write_known_hosts(self.known_hosts)

        self.overrides = {
            "LOCALAPPDATA": str(self.state),
            "XDG_STATE_HOME": str(self.state),
        }
        self.env_patcher = patch.dict(os.environ, self.overrides, clear=False)
        self.env_patcher.start()
        self.process: subprocess.Popen[str] | None = None
        self.session: dict | None = None
        self.start_daemon()

    def tearDown(self) -> None:
        try:
            self.stop_daemon()
        finally:
            self.server.stop()
            self.env_patcher.stop()
            self.tmp.cleanup()

    def child_env(self) -> dict[str, str]:
        env = os.environ.copy()
        env.update(self.overrides)
        env["PYTHONIOENCODING"] = "utf-8"
        return env

    def start_daemon(self) -> None:
        env = self.child_env()
        env["SSH_RELAY_REAL_SSH_PASSWORD"] = PASSWORD
        env["SSH_RELAY_REAL_SSH_PORT"] = str(self.server.port)
        env["SSH_RELAY_REAL_KNOWN_HOSTS"] = str(self.known_hosts)
        self.process = subprocess.Popen(
            [sys.executable, "-u", str(DAEMON_RUNNER)],
            cwd=str(ROOT),
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        )
        self.session = self.wait_session()
        self.wait_connected()

    def stop_daemon(self) -> tuple[str, str]:
        if self.process is None:
            return "", ""
        process = self.process
        if process.poll() is None and self.session is not None:
            try:
                core.request_daemon(self.session, "stop", response_timeout=2)
            except core.RelayError:
                pass
        try:
            stdout, stderr = process.communicate(timeout=3)
        except subprocess.TimeoutExpired:
            process.terminate()
            try:
                stdout, stderr = process.communicate(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                stdout, stderr = process.communicate(timeout=3)
        self.process = None
        self.session = None
        return stdout, stderr

    def fail_if_exited(self) -> None:
        if self.process is None or self.process.poll() is None:
            return
        stdout, stderr = self.process.communicate()
        self.fail(
            f"Real-SFTP daemon завершился раньше времени, код {self.process.returncode}.\n"
            f"stdout:\n{stdout}\nstderr:\n{stderr}"
        )

    def wait_session(self, timeout: float = 7.0) -> dict:
        path = core.session_file_path(SESSION_NAME)
        deadline = time.monotonic() + timeout
        last_error: Exception | None = None
        while time.monotonic() < deadline:
            self.fail_if_exited()
            try:
                json.loads(path.read_text(encoding="utf-8"))
                return core.read_session(SESSION_NAME)
            except (OSError, json.JSONDecodeError, core.RelayError) as exc:
                last_error = exc
            time.sleep(0.02)
        if last_error is not None:
            raise AssertionError(f"Session-файл real-SFTP daemon не стал доступен: {last_error}") from last_error
        raise AssertionError("Session-файл real-SFTP daemon не появился.")

    def wait_connected(self, timeout: float = 7.0) -> None:
        assert self.session is not None
        deadline = time.monotonic() + timeout
        last: dict | None = None
        while time.monotonic() < deadline:
            self.fail_if_exited()
            last = core.request_daemon(self.session, "status", response_timeout=2)
            if last.get("ok") and last.get("ssh_status") == "connected":
                return
            time.sleep(0.03)
        self.fail(f"Real SFTP SSH transport не перешёл в connected: {last}")

    def run_cli(self, *arguments: str, timeout: float = 30.0) -> subprocess.CompletedProcess[str]:
        self.fail_if_exited()
        return subprocess.run(
            [sys.executable, str(ROOT / "ssh_relay.py"), *arguments],
            cwd=str(ROOT),
            env=self.child_env(),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )

    @staticmethod
    def payload() -> bytes:
        # Чуть больше 1 МиБ, чтобы новый transfer-протокол выполнил минимум два чанка.
        return bytes(range(256)) * 4097 + b"ssh-relay-real-sftp-tail"

    def legacy_upload(self, path, *, overwrite):
        # Обычный local_path выбирает одноразовый upload без служебных параметров.
        return core.request_daemon(self.session, "upload", local_path="x", remote_path=path,
                                   content_b64=base64.b64encode(b"new").decode("ascii"),
                                   overwrite=overwrite, create_dirs=False)

    def test_legacy_upload_requires_explicit_filename(self):
        folder = self.remote_root / "regular"
        folder.mkdir()
        target = folder / "x"
        for suffix in ("/", "\\", "/\\"):
            for existing in (False, True):
                with self.subTest(suffix=suffix, existing=existing):
                    target.unlink(missing_ok=True)
                    if existing:
                        target.write_bytes(b"old")
                    result = self.legacy_upload("regular/x" + suffix, overwrite=existing)
                    self.assertEqual({"x": b"old"} if existing else {},
                                     {p.name: p.read_bytes() for p in folder.iterdir()})
                    self.assertFalse(result["ok"])
        target.unlink(missing_ok=True)
        for overwrite in (False, True):
            if overwrite:
                target.write_bytes(b"old")
            self.assertTrue(self.legacy_upload(r"regular\x", overwrite=overwrite)["ok"])
            self.assertEqual(b"new", target.read_bytes())
        self.assertEqual([], self.server.commands)

    def test_legacy_upload_never_deletes_target_or_retries_rename(self):
        target = self.remote_root / "x"
        replace = _RootedSFTPServer.posix_rename
        remove = _RootedSFTPServer.remove
        for lost_reply in (False, True):
            with self.subTest(lost_reply=lost_reply):
                target.write_bytes(b"old")
                removed = []

                def record_remove(server, path):
                    removed.append(path)
                    return remove(server, path)

                def unconfirmed(server, source, dest):
                    if lost_reply:
                        # Замена произошла, но вместо подтверждения клиент получил ошибку.
                        replace(server, source, dest)
                    return paramiko.SFTP_FAILURE

                with patch.object(_RootedSFTPServer, "remove", record_remove), \
                        patch.object(_RootedSFTPServer, "posix_rename", autospec=True,
                                     side_effect=unconfirmed) as atomic, \
                        patch.object(_RootedSFTPServer, "rename", return_value=paramiko.SFTP_PERMISSION_DENIED) as rename:
                    result = self.legacy_upload("x", overwrite=True)
                self.assertFalse(result["ok"])
                self.assertIn("не подтвердил переименование", result["protocol_error"])
                self.assertNotIn("x", removed)
                atomic.assert_called_once()
                rename.assert_not_called()
                self.assertEqual([target], list(self.remote_root.iterdir()))
                self.assertEqual(b"new" if lost_reply else b"old", target.read_bytes())
        target.unlink()
        with patch.object(_RootedSFTPServer, "posix_rename", return_value=paramiko.SFTP_OP_UNSUPPORTED) as atomic:
            self.assertTrue(self.legacy_upload("x", overwrite=True)["ok"])
            atomic.assert_not_called()
        self.assertEqual(b"new", target.read_bytes())
        self.assertEqual([], self.server.commands)

    def test_sftp_auto_directory_syntax_and_legacy_requests(self):
        source = self.local_root / "x"
        source.write_bytes(b"new")
        folder = self.remote_root / "dst"
        folder.mkdir()
        args = ("upload", "--name", SESSION_NAME, source)
        for method in ("auto", "sftp"):
            for name, parent in (("dst\\", folder), (r"dst\.", folder), (r"dst\..", self.remote_root)):
                with self.subTest(method=method, name=name):
                    result = self.run_cli(*args, "--backend", method, name)
                    self.assertEqual(0, result.returncode, result.stderr)
                    self.assertEqual(b"new", (parent / "x").read_bytes())
                    (parent / "x").unlink()
        # Клиент 0.19 не передаёт detect_directory и не понимает ответ о папке.
        for present in (False, True):
            target = self.remote_root / "name"
            if present:
                target.write_bytes(b"old")
            probe = core.request_daemon(self.session, "upload", remote_path="name\\", overwrite=True,
                                        create_dirs=False, content_b64="", local_path=transfers.encode_transfer_path(
                                            "x", kind="upload", phase="probe", backend="auto", total_size=3))
            self.assertFalse(probe["ok"])
            result = self.run_cli(*args, "--overwrite", "name\\")
            self.assertEqual(1, result.returncode, result.stderr)
            self.assertEqual(present, target.exists())
            if present:
                self.assertEqual(b"old", target.read_bytes())
        self.assertEqual([], self.server.commands)

    @unittest.skipIf(os.name == "nt", "Создание символических ссылок требует прав Windows.")
    def test_sftp_rechecks_directory_before_begin(self):
        folder = self.remote_root / "folder"
        (folder / "sub").mkdir(parents=True)
        other = self.remote_root / "other"
        (other / "sub").mkdir(parents=True)
        target = other / "sub" / "x"
        target.write_bytes(b"old")

        def send(phase, **options):
            return core.request_daemon(
                self.session, "upload", remote_path="folder/./sub/x", overwrite=True,
                create_dirs=True, content_b64="", **options,
                local_path=transfers.encode_transfer_path(
                    "x", kind="upload", phase=phase, backend="sftp", total_size=3))

        probe = send("probe")
        self.assertTrue(probe["ok"])
        folder.rename(self.remote_root / "original")
        folder.symlink_to(other, target_is_directory=True)
        checked = []
        original = _RootedSFTPServer.lstat

        def record(server, path):
            checked.append(path)
            return original(server, path)

        with patch.object(_RootedSFTPServer, "lstat", record):
            result = send("begin", expected_upload_connection=probe["upload_connection"])
        self.assertFalse(result["ok"])
        self.assertEqual(["folder"], checked)
        self.assertEqual(b"old", target.read_bytes())
        self.assertEqual([target], list(target.parent.iterdir()))
        self.assertEqual([], self.server.commands)

    def test_sftp_probe_errors_preserve_partial(self):
        source = self.local_root / "x"
        source.write_bytes(b"new")
        folder = self.remote_root / "dst"
        folder.mkdir()
        partial = folder / ".x.ssh-relay.part"
        partial.write_bytes(b"preserve")
        original = _RootedSFTPServer.lstat
        for failure in (paramiko.SFTP_PERMISSION_DENIED, paramiko.SFTP_FAILURE):
            checked = []

            def denied(server, path):
                if path == "dst/" + partial.name:
                    checked.append(path)
                    return failure
                return original(server, path)

            with self.subTest(failure=failure), patch.object(_RootedSFTPServer, "lstat", denied), \
                    patch.object(_RootedSFTPServer, "open", return_value=paramiko.SFTP_FAILURE) as opened:
                result = self.run_cli("upload", "--name", SESSION_NAME, "--create-dirs", source, "dst")
                self.assertEqual(1, result.returncode)
                self.assertIn("SFTP не подтвердил", result.stderr)
                self.assertEqual(["dst/" + partial.name], checked)
                opened.assert_not_called()
                self.assertEqual(b"preserve", partial.read_bytes())
                self.assertFalse((folder / "x").exists())
                self.assertEqual([], self.server.commands)

    @unittest.skipIf(os.name == "nt", "Создание символических ссылок требует прав Windows.")
    def test_sftp_partial_symlink_and_exclusive_creation(self):
        source = self.local_root / "x"
        source.write_bytes(b"new")
        folder = self.remote_root / "dst"
        folder.mkdir()
        partial = folder / ".x.ssh-relay.part"
        other = self.remote_root / "other"
        partial.symlink_to(other)
        args = ("upload", "--name", SESSION_NAME, source)
        for path in ("dst", "dst/", "dst/x"):
            for flags in ((), ("--overwrite", "--discard-partial")):
                with self.subTest(path=path, flags=flags):
                    result = self.run_cli(*args, path, *flags)
                    self.assertEqual(1, result.returncode, result.stderr)
                    self.assertTrue(partial.is_symlink())
                    self.assertFalse(other.exists())
                    self.assertFalse((folder / "x").exists())
        partial.unlink()
        original = _RootedSFTPServer.open

        def concurrent_create(server, path, flags, attr):
            if flags & os.O_CREAT:
                partial.write_bytes(b"other writer")
            return original(server, path, flags, attr)

        with patch.object(_RootedSFTPServer, "open", concurrent_create):
            self.assertEqual(1, self.run_cli(*args, "dst").returncode)
        self.assertEqual(b"other writer", partial.read_bytes())
        self.assertFalse((folder / "x").exists())
        self.assertEqual([], self.server.commands)

    @unittest.skipIf(os.name == "nt", "Создание символических ссылок требует прав Windows.")
    def test_sftp_rechecks_partial_before_writing_and_publishing(self):
        partial = self.remote_root / ".x.ssh-relay.part"
        other = self.remote_root / "other"
        partial.symlink_to(other)
        for phase in ("begin", "chunk", "finish"):
            with self.subTest(phase=phase):
                expected = b"old" if phase == "finish" else b""
                other.write_bytes(expected)
                reply = core.request_daemon(
                    self.session, "upload", remote_path="x", overwrite=True, create_dirs=False,
                    content_b64="YWJj" if phase == "chunk" else "",
                    local_path=transfers.encode_transfer_path(
                        "x", kind="upload", phase=phase, backend="sftp", total_size=3,
                        offset=0, discard_partial=True))
                self.assertFalse(reply["ok"])
                self.assertIn("обычный частичный файл", reply["protocol_error"])
                self.assertTrue(partial.is_symlink())
                self.assertEqual(expected, other.read_bytes())
                self.assertFalse((self.remote_root / "x").exists())
        self.assertEqual([], self.server.commands)

    def test_sftp_directory_targets(self):
        source = self.local_root / "Имя с пробелом.bin"
        source.write_bytes(b"payload")
        folder = self.remote_root / "incoming"
        folder.mkdir(parents=True, exist_ok=True)
        args = ("upload", "--name", SESSION_NAME, source)
        upload = self.run_cli(*args, "/incoming")
        self.assertEqual(0, upload.returncode, upload.stderr)
        self.assertEqual(source.read_bytes(), (folder / source.name).read_bytes())
        self.assertEqual(1, self.run_cli(*args, "/incoming/").returncode)
        self.assertEqual(1, self.run_cli(*args, "/missing/").returncode)
        self.assertFalse((self.remote_root / "missing").exists())
        created = self.run_cli(*args, "--create-dirs", "/new/")
        self.assertEqual(0, created.returncode, created.stderr)
        self.assertEqual(source.read_bytes(), (self.remote_root / "new" / source.name).read_bytes())
        target = self.local_root / "saved"
        remote = "/incoming/" + source.name
        get = ("download", "--name", SESSION_NAME, remote)
        self.assertEqual(1, self.run_cli(*get, str(target) + "/").returncode)
        self.assertFalse(target.exists())
        result = self.run_cli(*get, "--create-dirs", str(target) + "/")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual(source.read_bytes(), (target / source.name).read_bytes())
        self.assertEqual(1, self.run_cli(*get, target).returncode)
        (target / source.name).write_bytes(b"old")
        self.assertEqual(0, self.run_cli("download", "--name", SESSION_NAME, "--overwrite",
                                         remote.replace("/", "\\"), target).returncode)
        self.assertEqual(source.read_bytes(), (target / source.name).read_bytes())
        (folder / source.name).unlink()
        (folder / source.name).mkdir()
        self.assertEqual(1, self.run_cli(*args, "--overwrite", "/incoming").returncode)
        self.assertEqual([], list((folder / source.name).iterdir()))

    def test_real_sftp_multichunk_upload_download_roundtrip(self) -> None:
        payload = self.payload()
        source = self.local_root / "source.bin"
        source.write_bytes(payload)
        remote = self.remote_root / "nested" / "roundtrip.bin"

        without_dirs = self.run_cli(
            "upload",
            "--name",
            SESSION_NAME,
            str(source),
            "/nested/roundtrip.bin",
        )
        self.assertEqual(1, without_dirs.returncode, without_dirs.stdout + without_dirs.stderr)
        self.assertFalse((self.remote_root / "nested").exists())

        upload = self.run_cli(
            "upload",
            "--name",
            SESSION_NAME,
            "--create-dirs",
            str(source),
            "/nested/roundtrip.bin",
        )
        self.assertEqual(0, upload.returncode, upload.stdout + upload.stderr)
        self.assertEqual(payload, remote.read_bytes())
        self.assertFalse((remote.parent / ".roundtrip.bin.ssh-relay.part").exists())
        self.assertIn("Загружено:", upload.stdout)

        target = self.local_root / "downloaded.bin"
        download = self.run_cli(
            "download",
            "--name",
            SESSION_NAME,
            "/nested/roundtrip.bin",
            str(target),
        )
        self.assertEqual(0, download.returncode, download.stdout + download.stderr)
        self.assertEqual(payload, target.read_bytes())
        self.assertFalse((target.parent / ".downloaded.bin.ssh-relay.part").exists())
        self.assertIn("Скачано:", download.stdout)

    def test_real_sftp_upload_overwrite_uses_safe_replace(self) -> None:
        source = self.local_root / "replace-source.bin"
        source.write_bytes(b"new-content")
        remote = self.remote_root / "replace.bin"
        remote.write_bytes(b"old-content")

        refused = self.run_cli(
            "upload",
            "--name",
            SESSION_NAME,
            str(source),
            "/replace.bin",
        )
        self.assertEqual(1, refused.returncode, refused.stdout + refused.stderr)
        self.assertEqual(b"old-content", remote.read_bytes())
        self.assertFalse((self.remote_root / ".replace.bin.ssh-relay.part").exists())

        replaced = self.run_cli(
            "upload",
            "--name",
            SESSION_NAME,
            "--overwrite",
            str(source),
            "/replace.bin",
        )
        self.assertEqual(0, replaced.returncode, replaced.stdout + replaced.stderr)
        self.assertEqual(b"new-content", remote.read_bytes())
        self.assertFalse((self.remote_root / ".replace.bin.ssh-relay.part").exists())

    def test_real_sftp_existing_partial_requires_explicit_discard(self) -> None:
        source = self.local_root / "resume-source.bin"
        source.write_bytes(b"complete-new-file")
        partial = self.remote_root / ".resume.bin.ssh-relay.part"
        partial.write_bytes(b"old-partial")

        refused = self.run_cli(
            "upload",
            "--name",
            SESSION_NAME,
            str(source),
            "/resume.bin",
        )
        self.assertEqual(1, refused.returncode, refused.stdout + refused.stderr)
        self.assertIn("Найден частичный удалённый файл", refused.stderr)
        self.assertEqual(b"old-partial", partial.read_bytes())
        self.assertFalse((self.remote_root / "resume.bin").exists())

        restarted = self.run_cli(
            "upload",
            "--name",
            SESSION_NAME,
            "--discard-partial",
            str(source),
            "/resume.bin",
        )
        self.assertEqual(0, restarted.returncode, restarted.stdout + restarted.stderr)
        self.assertEqual(b"complete-new-file", (self.remote_root / "resume.bin").read_bytes())
        self.assertFalse(partial.exists())

    def test_real_sftp_download_overwrite_preserves_existing_until_authorized(self) -> None:
        remote = self.remote_root / "download.bin"
        remote.write_bytes(b"remote-new")
        target = self.local_root / "download-target.bin"
        target.write_bytes(b"local-old")

        refused = self.run_cli(
            "download",
            "--name",
            SESSION_NAME,
            "/download.bin",
            str(target),
        )
        self.assertEqual(1, refused.returncode, refused.stdout + refused.stderr)
        self.assertEqual(b"local-old", target.read_bytes())

        replaced = self.run_cli(
            "download",
            "--name",
            SESSION_NAME,
            "--overwrite",
            "/download.bin",
            str(target),
        )
        self.assertEqual(0, replaced.returncode, replaced.stdout + replaced.stderr)
        self.assertEqual(b"remote-new", target.read_bytes())

    def configure_windows_transfer(self, *, interrupt=False, corrupt=False, finish_fault=None):
        self.stop_daemon()
        self.server.sftp_root = None
        self.finish_done = threading.Event()
        self.finish_codes = []
        command = transfers._WINDOWS_COMMAND
        self.assertLess(len(command), 8192)
        # На Linux запускаем тот же код Python для относительных путей внутри стенда.
        script = command.split('"')[1].replace("sys.platform == 'win32' or sys.exit(17); ", "")

        def serve(channel, requested):
            try:
                channel.settimeout(8)
                with channel.makefile("rb") as stream:
                    data = stream.read(transfers.TRANSFER_CHUNK_SIZE + 65536)
                if requested != command:
                    channel.send_exit_status(1)
                    return
                header = json.loads(data.split(b"\n", 1)[0])
                program = script
                if header["phase"] == "finish" and finish_fault == "slow":
                    # Задержка внутри хеширования уже после запуска часов помощника.
                    program = ("import hashlib,time; original=hashlib.sha256; "
                               "hashlib.sha256=lambda: (time.sleep(2),original())[1]; " + script)
                if header["phase"] == "finish" and finish_fault == "checksum":
                    header["sha256"] = "0" * 64
                    data = json.dumps(header).encode("ascii") + b"\n"
                result = subprocess.run([sys.executable, "-I", "-S", "-c", program],
                                        input=data, timeout=8, capture_output=True, cwd=self.remote_root)
                if header["phase"] == "finish":
                    self.finish_codes.append(result.returncode)
                    self.finish_done.set()
                    if finish_fault in ("lost", "slow"):
                        return
                output = result.stdout
                if header["phase"] == "chunk" and not result.returncode:
                    if interrupt:
                        channel.get_transport().close()
                        return
                    if corrupt and header["kind"] == "download" and output:
                        output = bytes([output[0] ^ 1]) + output[1:]
                channel.sendall(output)
                channel.sendall_stderr(b"SECRET-STDERR")
                channel.send_exit_status(result.returncode)
            finally:
                channel.close()

        self.server.execute_command = serve
        self.start_daemon()

    def windows_cli(self, *args, code=0):
        result = self.run_cli(*args, "--name", SESSION_NAME, "--windows")
        self.assertEqual(result.returncode, code, result.stdout + result.stderr)
        self.assertNotIn("SECRET-STDERR", result.stdout + result.stderr)
        if not code:
            self.assertIn("exec-stream", result.stdout)
        return result

    def test_windows_directory_targets_and_resume(self):
        self.configure_windows_transfer()
        source = self.local_root / "Мой файл.bin"
        source.write_bytes(b"abc\x00def")
        self.windows_cli("upload", source, "box\\", code=1)
        self.windows_cli("upload", source, "box\\", "--create-dirs")
        target = self.remote_root / "box" / source.name
        self.assertEqual(source.read_bytes(), target.read_bytes())
        self.windows_cli("upload", source, "box", code=1)
        target.unlink()
        transfers.local_partial_path(target).write_bytes(b"abc")
        self.windows_cli("upload", "--resume", source, "box")
        self.assertEqual(source.read_bytes(), target.read_bytes())
        source.unlink()
        transfers.local_partial_path(source).write_bytes(b"ab")
        self.windows_cli("download", "--resume", "box\\" + target.name, self.local_root)
        self.assertEqual(source.read_bytes(), target.read_bytes())
        self.windows_cli("upload", source, ".")
        self.assertEqual(source.read_bytes(), (self.remote_root / source.name).read_bytes())

    def test_windows_finish_timeout_and_lost_confirmation(self):
        source = self.local_root / "data"
        source.write_bytes(b"new")
        remote = self.remote_root / "dest"
        partial = transfers.local_partial_path(remote)
        for fault in ("lost", "slow"):
            with self.subTest(fault=fault):
                self.configure_windows_transfer(finish_fault=fault)
                remote.write_bytes(b"old")
                result = self.windows_cli("upload", source, "dest", "--overwrite", "--idle-timeout", "1", code=1)
                self.assertTrue(self.finish_done.wait(6), result.stderr)
                self.assertEqual(self.finish_codes, [19 if fault == "slow" else 0])
                self.assertIn("Результат финальной записи неизвестен", result.stderr)
                self.assertIn("Без записи", result.stderr)
                self.assertIn("SHA-256", result.stderr)
                self.assertIn(partial.name, result.stderr)
                for misleading in ("Передача остановлена", "обычным upload", "py.exe"):
                    self.assertNotIn(misleading, result.stderr)
                if fault == "lost":
                    self.assertIn("без кода завершения", result.stderr)
                    self.assertEqual(remote.read_bytes(), b"new")
                    self.assertFalse(partial.exists())
                else:
                    self.assertEqual(remote.read_bytes(), b"old")
                    self.assertEqual(partial.read_bytes(), b"new")

    def test_windows_finish_explicit_rejection(self):
        self.configure_windows_transfer(finish_fault="checksum")
        source = self.local_root / "data"
        source.write_bytes(b"new")
        remote = self.remote_root / "dest"
        remote.write_bytes(b"old")
        result = self.windows_cli("upload", source, "dest", "--overwrite", code=1)
        self.assertIn("Не совпадает SHA-256", result.stderr)
        self.assertNotIn("неизвестен", result.stderr)
        self.assertEqual(remote.read_bytes(), b"old")
        self.assertEqual(transfers.local_partial_path(remote).read_bytes(), b"new")

    def test_windows_helper_is_fixed_before_first_request(self):
        helper = self.root / "ssh_relay_windows_transfer.py"
        shutil.copyfile(ROOT / helper.name, helper)
        self.overrides["SSH_RELAY_TEST_WINDOWS_HELPER"] = str(helper)
        self.configure_windows_transfer()
        # Меняем временную копию после регистрации daemon, до первого запроса.
        helper.write_text("# другая сборка", encoding="utf-8")
        source = self.local_root / "data"
        source.write_bytes(b"binary")
        self.windows_cli("upload", source, "dest")
        helper.unlink()
        self.windows_cli("download", "dest", self.local_root / "copy")
        self.assertEqual(set(self.server.commands), {transfers._WINDOWS_COMMAND})

    def test_windows_full_partial_reports_zero_speed(self):
        self.configure_windows_transfer()
        source = self.local_root / "data"
        target = self.local_root / "copy"
        data = self.payload()
        source.write_bytes(data)
        for path in (self.remote_root / "dest", target):
            transfers.local_partial_path(path).write_bytes(data)
        for args in (("upload", source, "dest"), ("download", "dest", target)):
            result = self.windows_cli(*args, "--resume")
            progress = [line for line in result.stdout.splitlines() if "speed=" in line]
            self.assertTrue(progress)
            for line in progress:
                self.assertIn("percent=100.0", line)
                self.assertIn("speed=0.0B/s", line)
        self.assertEqual(target.read_bytes(), data)
        self.assertEqual(len(self.server.commands), 5)  # Без запросов блоков.

    def test_windows_exec_stream_direct(self):
        self.configure_windows_transfer()
        source = self.local_root / "data.bin"
        target = self.local_root / "result"
        name = "данные & %TEMP% $().bin"
        path = "nested\\" + name
        source.write_bytes(self.payload())
        self.windows_cli("upload", source, path, "--create-dirs", "--backend", "auto")
        self.windows_cli("download", path, target, "--backend", "auto")
        self.assertEqual(source.read_bytes(), target.read_bytes())
        self.assertNotIn(name, str(self.server.commands))
        self.assertNotIn("ssh-relay-real-sftp-tail", str(self.server.commands))
        source.write_bytes(b"")
        self.windows_cli("upload", source, path, code=1)
        self.assertEqual((self.remote_root / "nested" / name).read_bytes(), self.payload())
        self.windows_cli("upload", source, path, "--overwrite")
        self.windows_cli("download", path, target, "--overwrite")
        self.assertEqual(target.read_bytes(), b"")

    def test_windows_resume_checks_both_prefixes(self):
        self.configure_windows_transfer()
        source = self.local_root / "data"
        source.write_bytes(self.payload())
        target = self.local_root / "result"
        remote = self.remote_root / "dest"
        partial = transfers.local_partial_path(remote)
        partial.write_bytes(b"bad")
        self.windows_cli("upload", source, "dest", "--resume", code=1)
        self.assertEqual(partial.read_bytes(), b"bad")
        self.assertFalse(remote.exists())
        partial.write_bytes(self.payload()[:123])
        self.windows_cli("upload", source, "dest", "--resume")
        self.assertEqual(remote.read_bytes(), self.payload())
        local_part = transfers.local_partial_path(target)
        local_part.write_bytes(b"bad")
        self.windows_cli("download", "dest", target, "--resume", code=1)
        self.assertEqual(local_part.read_bytes(), b"bad")
        local_part.write_bytes(self.payload()[:123])
        self.windows_cli("download", "dest", target, "--resume")
        self.assertEqual(target.read_bytes(), self.payload())

    def test_windows_interruption_and_corruption(self):
        self.configure_windows_transfer(interrupt=True)
        source = self.local_root / "data"
        source.write_bytes(self.payload())
        remote = self.remote_root / "dest"
        remote.write_bytes(b"old")
        self.windows_cli("upload", source, "dest", "--overwrite", code=1)
        self.assertEqual(remote.read_bytes(), b"old")
        self.assertEqual(transfers.local_partial_path(remote).stat().st_size, transfers.TRANSFER_CHUNK_SIZE)
        self.configure_windows_transfer(corrupt=True)
        self.windows_cli("upload", source, "dest", "--resume", "--overwrite")
        self.assertEqual(remote.read_bytes(), self.payload())
        target = self.local_root / "target"
        target.write_bytes(b"keep")
        failed = self.windows_cli("download", "dest", target, "--overwrite", code=1)
        self.assertIn("SHA-256", failed.stderr)
        self.assertEqual(target.read_bytes(), b"keep")

    def test_windows_rejects_unsafe_paths(self):
        self.configure_windows_transfer()
        source = self.local_root / "data"
        source.write_bytes(b"x")
        for path in ("NUL.txt", "a:stream", "../escape", "//host/share/path", "C:foo", "a. "):
            self.windows_cli("upload", source, path, code=1)
        alias = self.remote_root / ".dest.ssh-relay.part"
        os.link(source, alias)
        self.windows_cli("upload", source, "dest", "--discard-partial", code=1)
        self.assertTrue(alias.exists())
        self.assertEqual(source.read_bytes(), b"x")

    def configure_upload(self, target, total, *, interrupt=False, corrupt=False, before_phase=None, spelling=None):
        self.stop_daemon()
        self.server.sftp_root = None
        name = os.fsencode(os.path.join(spelling, target.name) if spelling else target)
        allowed = {}
        for phase in ("probe", "begin", "chunk", "finish"):
            for offset in {0, total, *range(0, total, transfers.TRANSFER_CHUNK_SIZE)}:
                for overwrite in (False, True):
                    for discard in (False, True):
                        for pinned in (False, True) if phase == "probe" else (True,):
                            command = transfers._upload_command(
                                phase, len(name), offset, total, overwrite, True, discard, pinned=pinned)
                            allowed[command] = phase

        def serve(channel, command):
            try:
                channel.settimeout(4)
                with channel.makefile("rb") as stream:
                    data = stream.read(transfers.TRANSFER_CHUNK_SIZE + 8192)
                folder = os.fsencode(target.parent)
                directory_probe = transfers._upload_command("probe", len(folder), 0, total, False, True, False)
                is_folder = command == directory_probe and data == folder
                if not is_folder and (command not in allowed or not data.startswith(name)):
                    channel.send_exit_status(1)
                    return
                if before_phase and not is_folder:
                    before_phase(allowed[command])
                if corrupt and allowed.get(command) == "chunk":
                    data = data[:-1] + bytes([data[-1] ^ 1])
                result = subprocess.run(["/bin/sh", "-c", command], input=data, timeout=5,
                                        capture_output=True, cwd=self.remote_root)
                if interrupt and allowed.get(command) == "chunk":
                    channel.get_transport().close()
                    return
                channel.sendall(result.stdout)
                channel.sendall_stderr(b"PRIVATE-STDERR-MARKER")
                channel.send_exit_status(result.returncode)
            finally:
                channel.close()
        self.server.execute_command = serve
        self.start_daemon()

    @unittest.skipUnless(sys.platform.startswith("linux"), "Нужны утилиты Linux.")
    def test_exec_stream_literal_backslash_in_auto(self):
        source = self.local_root / r"a\b"
        source.write_bytes(b"content")
        folder = self.remote_root / "dir"
        folder.mkdir()
        refused = self.run_cli("upload", "--name", SESSION_NAME, source, "/")
        self.assertEqual(1, refused.returncode)
        self.assertFalse((self.remote_root / "a").exists())
        for path in (str(folder) + "/.", str(folder), str(folder) + "/"):
            with self.subTest(path=path):
                self.configure_upload(folder / source.name, 7, spelling=path)
                result = self.run_cli("upload", "--name", SESSION_NAME, "--create-dirs", source, path)
                self.assertEqual(0, result.returncode, result.stderr)
                self.assertEqual(source.read_bytes(), (folder / source.name).read_bytes())
                (folder / source.name).unlink()
        folder.rmdir()
        result = self.run_cli("upload", "--name", SESSION_NAME, "--create-dirs", source, str(folder) + "/")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual(source.read_bytes(), (folder / source.name).read_bytes())
        self.configure_upload(self.remote_root / source.name, 7, spelling=".")
        result = self.run_cli("upload", "--name", SESSION_NAME, "--create-dirs", source, ".")
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual(source.read_bytes(), (self.remote_root / source.name).read_bytes())

    @unittest.skipUnless(sys.platform.startswith("linux"), "Нужны утилиты Linux.")
    def test_exec_stream_rejects_directory_links_and_replacements(self):
        source = self.local_root / "x"
        source.write_bytes(b"new")
        other = self.remote_root / "other"
        other.mkdir(parents=True)
        folder = self.remote_root / "dst"
        folder.symlink_to(other, target_is_directory=True)
        args = ("upload", "--name", SESSION_NAME, "--backend", "exec-stream", "--create-dirs", source)
        for suffix in ("", "/", "/."):
            with self.subTest(suffix=suffix):
                path = str(folder) + suffix
                self.configure_upload(folder / source.name, 3, spelling=path)
                result = self.run_cli(*args, path)
                self.assertEqual(1, result.returncode)
                self.assertIn("ссылка", result.stderr)
                self.assertEqual([], list(other.iterdir()))
        folder.unlink()
        for phase in ("begin", "chunk", "finish"):
            for link in (False, True):
                with self.subTest(phase=phase, link=link):
                    folder.mkdir()
                    moved = self.remote_root / "old"

                    def replace(current):
                        if current == phase:
                            folder.rename(moved)
                            if link:
                                folder.symlink_to(other, target_is_directory=True)
                            else:
                                folder.mkdir()

                    self.configure_upload(folder / source.name, 3, before_phase=replace)
                    result = self.run_cli(*args, folder)
                    self.assertEqual(1, result.returncode)
                    self.assertTrue(moved.is_dir())
                    self.assertEqual([], list(folder.iterdir()))
                    self.assertEqual([], list(other.iterdir()))
                    self.assertFalse((moved / "x").exists())
                    if phase == "begin":
                        self.assertEqual([], list(moved.iterdir()))
                    else:
                        self.assertEqual(b"" if phase == "chunk" else b"new",
                                         (moved / ".x.ssh-relay.part").read_bytes())
                    if link:
                        folder.unlink()
                    else:
                        folder.rmdir()
                    shutil.rmtree(moved)

    @unittest.skipUnless(sys.platform.startswith("linux"), "Нужны утилиты Linux.")
    def test_exec_stream_directory_targets(self):
        source = self.local_root / "данные $(false).bin"
        source.write_bytes(b"abc\x00def")
        folder = self.remote_root / "dir"
        folder.mkdir(parents=True)
        target = folder / source.name
        self.configure_upload(target, source.stat().st_size)
        result = self.run_cli("upload", "--name", SESSION_NAME, "--create-dirs", source, folder)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertIn("exec-stream", result.stdout)
        self.assertEqual(source.read_bytes(), target.read_bytes())
        self.assertNotIn(target.name, str(self.server.commands))
        source.unlink()
        self.configure_exec_server(target)
        result = self.run_cli("download", "--name", SESSION_NAME, "--backend", "exec-stream",
                              target, self.local_root)
        self.assertEqual(0, result.returncode, result.stderr)
        self.assertEqual(source.read_bytes(), target.read_bytes())

    @unittest.skipUnless(sys.platform.startswith("linux"), "Нужны утилиты Linux.")
    def test_upload_exec_stream_binary_and_partial(self):
        target = self.remote_root / "new" / "тест ' $HOME ; $(false)\n"
        source = self.local_root / "source"
        data = bytes(range(256)) * 4100 + b"PRIVATE-BINARY"
        source.write_bytes(data)
        self.configure_upload(target, len(data))
        args = ["upload", "--name", SESSION_NAME, "--create-dirs", str(source), str(target)]
        forced = self.run_cli(*args, "--backend", "sftp")
        self.assertNotEqual(forced.returncode, 0)
        self.assertEqual(self.server.commands, [])
        self.assertFalse(target.parent.exists())
        auto = self.run_cli(*args)
        self.assertEqual(0, auto.returncode, auto.stderr)
        self.assertIn("exec-stream", auto.stdout)
        self.assertEqual(target.read_bytes(), data)
        self.assertNotIn("PRIVATE", auto.stdout + auto.stderr + str(self.server.commands))
        self.assertNotIn(target.name, str(self.server.commands))
        self.assertNotEqual(0, self.run_cli(*args).returncode)
        target.write_bytes(b"old")
        partial = Path(transfers.remote_partial_path(str(target)))
        partial.write_bytes(b"left")
        refused = self.run_cli(*args, "--overwrite")
        self.assertNotEqual(0, refused.returncode)
        self.assertEqual(b"old", target.read_bytes())
        self.assertEqual(b"left", partial.read_bytes())
        source.write_bytes(b"")
        self.configure_upload(target, 0)
        forced = self.run_cli(*args, "--backend", "exec-stream", "--overwrite", "--discard-partial")
        self.assertEqual(0, forced.returncode, forced.stderr)
        self.assertEqual(target.read_bytes(), b"")
        self.assertFalse(partial.exists())

    @unittest.skipUnless(sys.platform.startswith("linux"), "Нужны утилиты Linux.")
    def test_upload_exec_stream_interruption_and_corruption(self):
        source = self.local_root / "source"
        source.write_bytes(b"binary\x00")
        for interrupt in (False, True):
            target = self.remote_root / str(interrupt)
            target.write_bytes(b"old")
            self.configure_upload(target, 7, interrupt=interrupt, corrupt=not interrupt)
            previous = len(self.server.commands)
            result = self.run_cli("upload", "--name", SESSION_NAME, "--overwrite", "--create-dirs",
                                  str(source), str(target))
            self.assertNotEqual(0, result.returncode)
            self.assertEqual(b"old", target.read_bytes())
            self.assertTrue(Path(transfers.remote_partial_path(str(target))).exists())
            self.assertEqual(1, sum("oflag=append" in line for line in self.server.commands[previous:]))
            if not interrupt:
                self.assertIn("SHA-256", result.stderr)

    def test_upload_probe_timeout_and_sftp_error_do_not_fall_back(self):
        source = self.local_root / "source"
        source.write_bytes(b"binary")
        args = ["upload", "--name", SESSION_NAME, str(source), "/missing/target"]
        self.assertNotEqual(0, self.run_cli(*args).returncode)

        def delayed_reply(server, channel, name):
            time.sleep(0.5)
            return False

        with patch.object(_RelayTestServer, "check_channel_subsystem_request", delayed_reply):
            result = self.run_cli(*args, "--idle-timeout", "0.2")
        self.assertNotEqual(0, result.returncode)
        self.assertEqual([], self.server.commands)

    def test_upload_rejects_reconnect_before_write(self):
        arguments = dict(remote_path="/result", overwrite=False, create_dirs=False, content_b64="")
        probe = core.request_daemon(self.session, "upload", local_path=transfers.encode_transfer_path(
            "source", kind="upload", phase="probe", backend="auto", total_size=0), **arguments)
        self.assertEqual("sftp", probe["backend"])
        self.server.drop_all_transports()
        self.assertTrue(self.server.wait_for_connections(2))
        self.wait_connected()
        begin = core.request_daemon(self.session, "upload", expected_upload_connection=probe["upload_connection"],
                                    local_path=transfers.encode_transfer_path(
                                        "source", kind="upload", phase="begin", backend="sftp", total_size=0),
                                    **arguments)
        self.assertFalse(begin["ok"])
        self.assertIn("SSH-соединение изменилось", begin["protocol_error"])
        self.assertFalse((self.remote_root / ".result.ssh-relay.part").exists())

    def configure_exec_server(self, source, *, via=False, fail_chunk=False):
        """Стенд исполняет только заранее вычисленные чтения одного временного файла."""
        self.stop_daemon()
        self.server.sftp_root = None
        size = source.stat().st_size
        mtime = int(source.stat().st_mtime)
        probe = transfers._exec_file_command()
        commands = {probe}
        commands.update(transfers._exec_file_command(size, mtime, offset)
                        for offset in range(0, size, transfers.TRANSFER_CHUNK_SIZE))

        def serve(channel, command):
            try:
                channel.settimeout(5)
                with channel.makefile("rb") as stdin:
                    name = stdin.read(8192)
                if command not in commands or name != os.fsencode(source):
                    channel.send_exit_status(1)
                    return
                result = subprocess.run(["/bin/sh", "-c", command], input=name,
                                        capture_output=True, timeout=5)
                channel.sendall(result.stdout)
                channel.sendall_stderr(b"PRIVATE-STDERR-MARKER\n" + result.stderr)
                channel.send_exit_status(7 if fail_chunk and command != probe else result.returncode)
            finally:
                channel.close()

        self.server.execute_command = serve
        if via:
            forward = ReverseSSHFixture(paramiko.RSAKey.generate(2048), self.server.port)
            self.addCleanup(forward.stop)
            via_hosts = self.root / "via_known_hosts"
            forward.start(via_hosts)
            keys = paramiko.HostKeys()
            keys.add("unique-pc.invalid", self.host_key.get_name(), self.host_key)
            keys.save(str(self.known_hosts))
            self.overrides.update(SSH_RELAY_REAL_VIA_PORT=str(forward.port),
                                  SSH_RELAY_REAL_VIA_FORWARD_PORT=str(forward.forward_port),
                                  SSH_RELAY_REAL_VIA_KNOWN_HOSTS=str(via_hosts))
        self.start_daemon()

    def large_download(self, via):
        source = self.remote_root / "чей-то 'файл \\ $HOME.bin"
        block = bytes(range(256)) * 4096
        with source.open("wb") as stream:
            for _ in range(50):
                stream.write(block)
        self.configure_exec_server(source, via=via)
        target = self.local_root / "result"
        result = self.run_cli("download", "--name", SESSION_NAME, str(source), str(target), timeout=150)
        self.assertEqual(0, result.returncode, result.stdout + result.stderr)
        self.assertIn("exec-stream (сервер отклонил подсистему SFTP)", result.stdout)
        self.assertNotIn("PRIVATE-STDERR-MARKER", result.stdout + result.stderr)
        self.assertEqual(50 * 1024 * 1024, target.stat().st_size)

        def digest(path):
            checksum = hashlib.sha256()
            with path.open("rb") as stream:
                for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                    checksum.update(chunk)
            return checksum.digest()
        self.assertEqual(digest(source), digest(target))

    @unittest.skipUnless(sys.platform.startswith("linux"), "Нужен конечный узел Linux с /proc.")
    def test_exec_stream_50_mib_direct(self):
        self.large_download(via=False)

    @unittest.skipUnless(sys.platform.startswith("linux"), "Нужен конечный узел Linux с /proc.")
    def test_exec_stream_50_mib_via(self):
        self.large_download(via=True)

    def test_download_rejects_reconnect_between_blocks(self):
        source = self.remote_root / "source"
        source.write_bytes(b"data")
        arguments = {"remote_path": "/source", "overwrite": False, "create_dirs": False}
        probe = core.request_daemon(
            self.session, "download",
            local_path=transfers.encode_transfer_path("result", kind="download", phase="probe", backend="auto"),
            **arguments,
        )
        self.assertTrue(probe["ok"], probe)
        self.server.drop_all_transports()
        self.assertTrue(self.server.wait_for_connections(2))
        self.wait_connected()

        chunk = core.request_daemon(
            self.session, "download", expected_download_connection=probe["download_connection"],
            local_path=transfers.encode_transfer_path(
                "result", kind="download", phase="chunk", backend=probe["backend"],
                expected_size=probe["total_bytes"], expected_mtime=probe["remote_mtime"], offset=0,
            ),
            **arguments,
        )
        self.assertFalse(chunk["ok"], chunk)
        self.assertIn("SSH-соединение изменилось во время скачивания", chunk["protocol_error"])

    def test_sftp_failure_after_acceptance_never_attempts_exec(self):
        target = self.local_root / "old"
        target.write_bytes(b"old")
        result = self.run_cli("download", "--name", SESSION_NAME, "--overwrite", "/missing", str(target))
        self.assertEqual(1, result.returncode)
        self.assertEqual([], self.server.commands)
        self.assertEqual(b"old", target.read_bytes())

    def test_sftp_only_auto_and_forced(self):
        (self.remote_root / "source").write_bytes(b"sftp-only")
        with patch.object(_RelayTestServer, "check_channel_exec_request", return_value=False) as denied:
            for options in ([], ["--backend", "sftp"]):
                target = self.local_root / ("auto" if not options else "sftp")
                result = self.run_cli("download", "--name", SESSION_NAME, *options, "/source", str(target))
                self.assertEqual(0, result.returncode, result.stderr)
                self.assertIn("Способ скачивания: sftp", result.stdout)
                self.assertEqual(b"sftp-only", target.read_bytes())
            denied.assert_not_called()

    def test_subsystem_timeout_never_attempts_exec(self):
        def delayed_reply(server, channel, name):
            time.sleep(0.5)
            return False
        target = self.local_root / "old"
        target.write_bytes(b"old")
        with patch.object(_RelayTestServer, "check_channel_subsystem_request", delayed_reply):
            result = self.run_cli("download", "--name", SESSION_NAME, "--idle-timeout", "0.2",
                                  "--overwrite", "/file", str(target))
        self.assertEqual(1, result.returncode)
        self.assertEqual([], self.server.commands)
        self.assertEqual(b"old", target.read_bytes())

    def test_server_closes_without_subsystem_reply(self):
        def close_channel(server, channel, name):
            channel.close()
            return False
        with patch.object(_RelayTestServer, "check_channel_subsystem_request", close_channel):
            result = self.run_cli("download", "--name", SESSION_NAME, "/missing", str(self.local_root / "out"))
        self.assertEqual(1, result.returncode)
        self.assertEqual([], self.server.commands)

    def test_sftp_and_exec_denied(self):
        self.stop_daemon()
        self.server.sftp_root = None
        self.start_daemon()
        target = self.local_root / "out"
        with patch.object(_RelayTestServer, "check_channel_exec_request", return_value=False) as rejected:
            forced = self.run_cli("download", "--name", SESSION_NAME, "--backend", "sftp", "/x", str(target))
            self.assertEqual(1, forced.returncode)
            rejected.assert_not_called()
            auto = self.run_cli("download", "--name", SESSION_NAME, "/x", str(target))
            self.assertEqual(1, auto.returncode)
            rejected.assert_called_once()
            self.assertIn("отклонил подсистему SFTP", auto.stderr)
            self.assertIn("SSH exec", auto.stderr)
        self.assertFalse(target.exists())

    @unittest.skipUnless(sys.platform.startswith("linux"), "Нужен конечный узел Linux с /proc.")
    def test_forced_exec_empty_and_unreadable(self):
        source = self.remote_root / "empty"
        source.touch()
        self.configure_exec_server(source)
        target = self.local_root / "out"
        with patch.object(_RelayTestServer, "check_channel_subsystem_request", return_value=False) as subsystem:
            args = ["download", "--name", SESSION_NAME, "--backend", "exec-stream"]
            empty = self.run_cli(*args, str(source), str(target))
            self.assertEqual(0, empty.returncode, empty.stderr)
            self.assertEqual(b"", target.read_bytes())
            if os.geteuid() == 0:
                source.unlink()
            else:
                source.chmod(0)
            failed = self.run_cli(*args, "--overwrite", str(source), str(target))
            self.assertEqual(1, failed.returncode)
            subsystem.assert_not_called()

    @unittest.skipUnless(sys.platform.startswith("linux"), "Нужен конечный узел Linux с /proc.")
    def test_transport_loss_during_chunk_preserves_target(self):
        source = self.remote_root / "data"
        source.write_bytes(b"A" * (transfers.TRANSFER_CHUNK_SIZE + 1))
        self.configure_exec_server(source)
        serve = self.server.execute_command
        def interrupt(channel, command):
            if "skip=1 " in command:
                channel.get_transport().close()
                return
            serve(channel, command)
        self.server.execute_command = interrupt
        target = self.local_root / "out"
        target.write_bytes(b"old")
        result = self.run_cli("download", "--name", SESSION_NAME, "--overwrite", str(source), str(target))
        self.assertEqual(1, result.returncode)
        self.assertEqual(b"old", target.read_bytes())
        self.assertEqual(3, len(self.server.commands))
        self.assertEqual(transfers.TRANSFER_CHUNK_SIZE, transfers.local_partial_path(target).stat().st_size)

    @unittest.skipUnless(sys.platform.startswith("linux"), "Нужен конечный узел Linux с /proc.")
    def test_nonzero_after_data_preserves_target(self):
        source = self.remote_root / "data"
        source.write_bytes(b"PRIVATE-PAYLOAD")
        self.configure_exec_server(source, fail_chunk=True)
        target = self.local_root / "out"
        target.write_bytes(b"old")
        result = self.run_cli("download", "--name", SESSION_NAME, "--overwrite", str(source), str(target))
        self.assertEqual(1, result.returncode)
        self.assertIn("код завершения 7", result.stderr)
        self.assertEqual(b"old", target.read_bytes())
        self.assertNotIn("PRIVATE-", result.stdout + result.stderr)


if __name__ == "__main__":
    unittest.main()
