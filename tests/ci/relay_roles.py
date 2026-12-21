"""Опыт с двумя клиентами и закрытым журналом. Только Linux, без SSH и сетевых портов."""

from contextlib import ExitStack
from dataclasses import replace
import hashlib
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import uuid

from relay_admission import Refusal, Trial


HERE = Path(__file__).resolve().parent
CRED = struct.Struct("3i")


def check(ok, label):
    if not ok:
        raise RuntimeError(label)


def packet(peer, expected):
    data, headers, flags, _ = peer.recvmsg(64, socket.CMSG_SPACE(CRED.size))
    check(data and not flags and len(headers) == 1, "Сообщение без отправителя")
    level, kind, value = headers[0]
    check((level, kind) == (socket.SOL_SOCKET, socket.SCM_CREDENTIALS), "Нет полномочий ОС")
    check(CRED.unpack(value)[:2] == expected, "Отправитель изменился")
    return data


def client(role, fd, marker):
    with socket.socket(fileno=fd) as peer:
        peer.settimeout(15)
        check(peer.recv(16) == b"go", "Нет старта")
        # Маркер пуст. Данные и права других файлов не запрашиваются.
        answer = b""
        for flag in (os.O_RDONLY, os.O_WRONLY):
            try:
                os.close(os.open(marker, flag))
            except PermissionError:
                answer += b"-"
            else:
                answer += b"+"
        peer.sendall(answer)
        if role in ("A", "B"):
            peer.sendall(b"count")
            if role == "A":
                check(peer.recv(16) == b"accepted", "Отказ А")
                # Намеренно унаследованный тестовый канал. Владелец проверяет отправителя.
                child = os.fork()
                if child == 0:
                    peer.sendall(b"result")
                    os._exit(0)
                check(os.waitpid(child, 0)[1] == 0, "Дочерний запрос")
                check(peer.recv(16) == b"refused", "Запрос потомка")
                # Ответ об исполнении уже не получим.
                return
            check(peer.recv(16) == b"refused", "Чужая заявка")
            peer.sendall(b"result")
            check(peer.recv(16) == b"refused", "Утечка результата")


def stop(process):
    if process.poll() is None:
        process.kill()
        process.wait(timeout=5)


def witness(root):
    # Исполнитель из испытания agent-toolchain №175. Ни пути, ни аргументы от клиента не поступают.
    args = ["alpha", "два слова", ""]
    data = "строка\n".encode()
    run = subprocess.run([sys.executable, "-I", "-B", str(root / "witness.py"), *args],
                         cwd=root / "private", input=data, capture_output=True, timeout=5, env={})
    check(run.returncode == 7 and run.stdout == "выход\n".encode()
          and run.stderr == "ошибка\r\n".encode(), "Контрольные потоки и код завершения")
    digest = hashlib.sha256(json.dumps(args, ensure_ascii=True).encode() + b"\0" + data)
    check((root / "private/receipt").read_text() == digest.hexdigest(), "Аргументы и ввод")


def exchange(root, identities, same_project, update):
    owner, agent, relay = identities
    directory = root / "private"
    marker = directory / "marker"
    with ExitStack() as stack:
        peers = {}
        for role, uid in (("A", agent), ("B", agent), ("launcher", agent), ("ordinary", owner)):
            server, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            stack.enter_context(server)
            server.settimeout(15)
            server.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
            options = dict(user=uid, group=uid, extra_groups=[]) if os.getuid() == 0 else {}
            with child:
                process = subprocess.Popen(
                    [sys.executable, "-I", "-B", str(root / "client.py"), role,
                     str(child.fileno()), str(marker)], cwd=root, env={},
                    pass_fds=(child.fileno(),), stdin=subprocess.DEVNULL, **options)
            stack.callback(stop, process)
            peers[role] = (server, process, uid)

        # После подготовки ролей вся обработка выполняется без root.
        if os.getuid() == 0:
            os.setgroups([])
            os.setgid(relay)
            os.setuid(relay)
        check(os.getuid() == relay and relay > 0, "Роль ядра")
        marker.touch(mode=0o600)
        # В местном режиме числа различают роли только в Ledger.
        gate = Trial(directory / "trial.db", owner if owner != agent else -1, agent)
        b = replace(gate.actor, project="alpha" if same_project else "beta",
                    instance="B", channel=str(uuid.uuid4()))

        def receive(role):
            peer, proc, uid = peers[role]
            return packet(peer, (proc.pid, uid))

        for peer, _, _ in peers.values():
            peer.sendall(b"go")
        for role, (_, _, uid) in peers.items():
            access = receive(role)
            check(access == (b"++" if uid == relay else b"--"), "Неверные права маркера " + role)

        # Оба запроса уже в очереди до принятия единственного решения.
        check(receive("A") == receive("B") == b"count", "Неверная заявка")
        gate.propose(gate.actor, "one")
        try:
            gate.propose(b, "two")
        except Refusal as fault:
            check(str(fault) == "WRONG_CHANNEL", "Не тот отказ")
        else:
            raise RuntimeError("Разрешена заявка Б")
        peers["B"][0].sendall(b"refused")
        gate.decide(gate.owner)
        if update:
            other = replace(gate.actor, client_build="3" * 40)
            try:
                gate.dispatch(other)
            except Refusal as fault:
                check(str(fault) == "WRONG_CHANNEL", "Проверка обновления")
            else:
                raise RuntimeError("Действие перешло новой сборке")
        gate.dispatch(gate.actor, witness=lambda: witness(root))
        peers["A"][0].sendall(b"accepted")
        try:
            receive("A")
        except RuntimeError as fault:
            check(str(fault) == "Отправитель изменился", "Не тот отказ потомку")
        else:
            raise RuntimeError("Принят пакет от потомка")
        peers["A"][0].sendall(b"refused")
        check(peers["A"][1].wait(timeout=8) == 0, "А не завершился")
        check(receive("B") == b"result", "Запрос итога")
        for visitor in [b, replace(gate.actor, instance="A-child", channel=str(uuid.uuid4()))]:
            try:
                gate.result(visitor)
            except Refusal:
                pass
            else:
                raise RuntimeError("Итог доступен постороннему")
        peers["B"][0].sendall(b"refused")
        if update:
            for op in (gate.result, gate.dispatch):
                try:
                    op(other)
                except Refusal as fault:
                    check(str(fault) == "WRONG_CHANNEL", "Не тот отказ новой сборке")
                else:
                    raise RuntimeError("Перенос полномочий на другую сборку")
        check((directory / "count").read_bytes() == b"1", "Повтор исполнителя")
        check(gate.calls == 1 and Trial.review(gate.path, "one") == "completed", "Итог")
        for _, proc, _ in peers.values():
            check(proc.wait(timeout=10) == 0, "Ошибка клиента")
    print("same_project=%s changed_build=%s calls=1 owner_visible=%s launcher_visible=%s"
          % (same_project, update, owner == relay, agent == relay), flush=True)


def trial(mode):
    # Никаких изменений пользователей машины. Разные числовые UID — только в Actions.
    if mode == "local":
        check(os.getuid() > 0, "Нужен обычный пользователь")
        identities = (os.getuid(),) * 3
    else:
        check(os.getuid() == 0 and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted"
              and os.environ.get("GITHUB_ACTIONS") == "true", "Только одноразовый стенд")
        import pwd
        for uid in (41031, 41032, 41033):
            try:
                pwd.getpwuid(uid)
            except KeyError:
                continue
            raise RuntimeError("Идентификатор уже занят")
        identities = {"separate": (41031, 41032, 41033),
                      "shared": (41031, 41032, 41032)}[mode]

    for same in (False, True):
        for changed in (False, True):
            with tempfile.TemporaryDirectory(dir="/tmp") as tmp:
                root = Path(tmp)
                src = HERE.parents[1] / "_trial/tools/tests/structured_trial/witness.py"
                data = src.read_bytes()
                check(hashlib.sha256(data).hexdigest() == "0233e8702f8a07af7d470b608d55d53646000acc405986bffb0cdeccf9ff8be8", "Ревизия исполнителя")
                (root / "witness.py").write_bytes(data)
                (root / "witness.py").chmod(0o444)
                script = root / "client.py"
                # В дочерних процессах нет механизма подтверждения и журнала.
                import inspect
                script.write_text("import sys, os, socket\n" + inspect.getsource(check)
                                  + inspect.getsource(client)
                                  + "\nclient(sys.argv[1], int(sys.argv[2]), sys.argv[3])\n")
                script.chmod(0o555)
                private = root / "private"
                private.mkdir(mode=0o700)
                if mode != "local":
                    os.chown(private, identities[2], identities[2])
                root.chmod(0o711)
                # При удалении временных данных остаётся исходная роль.
                pid = os.fork()
                if pid == 0:
                    try:
                        exchange(root, identities, same, changed)
                    except BaseException:
                        import traceback
                        traceback.print_exc()
                        os._exit(1)
                    os._exit(0)
                check(os.waitpid(pid, 0)[1] == 0, "Проверка ролей не прошла")


if __name__ == "__main__":
    trial(*sys.argv[1:])
