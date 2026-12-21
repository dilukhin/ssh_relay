"""Две временные роли и четыре пустых файла в GitHub Actions. Только Windows Server 2022."""
from contextlib import ExitStack
import os
from pathlib import Path
import re
import secrets
import shutil
import subprocess
import tempfile
import time


def run(*args):
    return subprocess.run(args, check=True, timeout=30, capture_output=True)


def remove(sc, name):
    subprocess.run([sc, "stop", name], capture_output=True, timeout=20)
    run(sc, "delete", name)
    for _ in range(60):
        if subprocess.run([sc, "query", name], capture_output=True, timeout=10).returncode == 1060:
            return
        time.sleep(0.25)
    raise RuntimeError("Удаление временной службы не подтверждено")


def check(ok):
    if not ok:
        raise RuntimeError("Не пройдена проверка ролей на одноразовой Windows")


def trial(shared):
    system = Path(os.environ["SystemRoot"])
    sc = system / "System32/sc.exe"
    acl = system / "System32/icacls.exe"
    prefix = "Iso" + secrets.token_hex(8)
    relay, launcher = prefix + "Relay", prefix + "Launcher"
    with tempfile.TemporaryDirectory(dir=os.environ["ProgramData"]) as directory, ExitStack() as stack:
        root = Path(directory)
        run(acl, root, "/inheritance:r", "/grant:r", "*S-1-5-32-544:(OI)(CI)F", "*S-1-5-18:(OI)(CI)F")
        image = root / (relay + ".exe")
        run(system / "Microsoft.NET/Framework64/v4.0.30319/csc.exe", "/nologo",
            "/reference:System.ServiceProcess.dll", "/out:" + str(image),
            Path(__file__).with_name("RelayFileTrial.cs"))
        shutil.copyfile(image, root / (launcher + ".exe"))
        data = root / "data"
        data.mkdir()
        for marker in ("control", "protected"):
            (data / marker).touch()

        def sid(name):
            return "NT SERVICE\\" + name

        for name in (relay, launcher):
            target = root / (name + ".exe")
            account = "NT AUTHORITY\\LocalService" if shared else sid(name)
            run(sc, "create", name, "binPath=", '"' + str(target) + '"',
                "start=", "demand", "obj=", account)
            stack.callback(remove, sc, name)
            run(sc, "privs", name, "SeChangeNotifyPrivilege")
            run(sc, "sidtype", name, "unrestricted")
            run(acl, root, "/grant", sid(name) + ":RX")
            run(acl, target, "/grant", sid(name) + ":RX")
            report = root / (name + ".result")
            report.touch()
            run(acl, report, "/grant", sid(name) + ":M")
        run(acl, data, "/grant", sid(relay) + ":(OI)(CI)M", sid(launcher) + ":RX")
        run(acl, data / "control", "/grant", "*S-1-5-19:M" if shared else sid(launcher) + ":M")

        for name in (relay, launcher):
            run(sc, "start", name)
            report = root / (name + ".result")
            for _ in range(100):
                try:
                    value = report.read_text(encoding="ascii")
                except PermissionError:
                    value = ""
                if re.fullmatch(r"(shared|virtual)( [+-]{3}){4}", value):
                    break
                time.sleep(0.1)
            else:
                raise RuntimeError("Нет результата службы")
            role, control, protected, created, explicit = value.split()
            check(role == ("shared" if shared else "virtual"))
            print(role, "relay" if name == relay else "launcher", control, protected, created, explicit, flush=True)
            check(control[:2] == "++")
            if name == relay:
                check(protected[:2] == created[:2] == "++")
                check(explicit == "++-")
            else:
                check(protected == explicit == "---")
                if not shared:
                    check(created == "---")
                print("created_file_isolated", created == "---", flush=True)


if __name__ == "__main__":
    check(os.name == "nt" and os.environ.get("GITHUB_ACTIONS") == "true"
          and os.environ.get("RUNNER_ENVIRONMENT") == "github-hosted")
    trial(False)
    trial(True)
    print("Обе пары испытательных служб удалены")
