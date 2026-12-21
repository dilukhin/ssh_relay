#!/usr/bin/env python3
"""Запуск настоящего relay-daemon против локального Paramiko SSH-server."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

# В отдельном тестовом процессе только помощник читается из временной копии.
# Перенаправление должно действовать ещё до косвенного импорта transfers.
if helper_copy := os.environ.get("SSH_RELAY_TEST_WINDOWS_HELPER"):
    helper = Path(__file__).resolve().parents[1] / "ssh_relay_windows_transfer.py"
    original_read = Path.read_bytes

    def read_bytes(path):
        return original_read(Path(helper_copy) if path == helper else path)

    Path.read_bytes = read_bytes

import ssh_relay_core as core


PASSWORD = os.environ["SSH_RELAY_REAL_SSH_PASSWORD"]


def main() -> int:
    core.getpass.getpass = lambda prompt: "via-test-password" if "посредника" in prompt else PASSWORD
    core.DEFAULT_RECONNECT_WAIT = 2
    core.RECONNECT_DELAYS = (0.10, 0.10, 0.20, 0.20)
    core.SSH_MONITOR_INTERVAL = 0.05
    if os.environ.get("SSH_RELAY_TEST_PROBE"):
        core.SSH_PROBE_INTERVAL = 0.4
        core.SSH_PROBE_TIMEOUT = 0.8
    if os.environ.get("SSH_RELAY_TEST_LOSE_OFFER"):
        import ssh_relay_peer_routes as peers
        read = peers.read_offer

        def read_offer(client):
            if not client.route.expected_sha256:
                raise TimeoutError
            return read(client)
        peers.read_offer = read_offer

    import ssh_relay

    arguments = [
            "daemon",
            "--name",
            "ci-real-ssh",
            "--host",
            "127.0.0.1",
            "--port",
            os.environ["SSH_RELAY_REAL_SSH_PORT"],
            "--user",
            "donpedro",
            "--known-hosts",
            os.environ["SSH_RELAY_REAL_KNOWN_HOSTS"],
            "--command-timeout",
            "2",
        ]
    if os.environ.get("SSH_RELAY_REAL_ENABLE_SUDO") == "1":
        arguments.append("--enable-sudo")
    if "SSH_RELAY_REAL_VIA_PORT" in os.environ:
        arguments[arguments.index("--host") + 1] = "unique-pc.invalid"
        arguments[arguments.index("--port") + 1] = "22"
        arguments.extend(["--via-host", "127.0.0.1", "--via-port", os.environ["SSH_RELAY_REAL_VIA_PORT"],
                          "--via-user", "via-user", "--via-known-hosts", os.environ["SSH_RELAY_REAL_VIA_KNOWN_HOSTS"],
                          "--via-target-port", os.environ["SSH_RELAY_REAL_VIA_FORWARD_PORT"]])
    arguments.extend(json.loads(os.environ.get("SSH_RELAY_TEST_PEER_OPTIONS", "[]")))
    args = ssh_relay.build_parser().parse_args(arguments)
    return int(args.handler(args))


if __name__ == "__main__":
    raise SystemExit(main())
