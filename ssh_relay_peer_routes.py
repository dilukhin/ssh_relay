"""Приём резервных SSH-маршрутов от проверенного конечного узла."""
from __future__ import annotations

import base64
from contextlib import closing
import ipaddress
import hashlib
import json
from pathlib import Path
import re
import sqlite3
import os

from ssh_relay_route import Route
import ssh_relay_transfers as transfers

FILE = ".tunnelctl-peer-routes-v1.json"
LIMIT = 65536


def unique_fields(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Повтор поля в объявлении маршрутов.")
        result[key] = value
    return result


def hostname(value):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError("Некорректный адрес VPS.")
    try:
        if "%" not in value:
            return str(ipaddress.ip_address(value))
    except ValueError:
        pass
    value = value.removesuffix(".").lower()
    if len(value) > 253 or not all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
                                   for label in value.split(".")):
        raise ValueError("Некорректное имя VPS.")
    return value


def fingerprint(value):
    if not isinstance(value, str) or not re.fullmatch(r"SHA256:[A-Za-z0-9+/]{43}", value):
        raise ValueError("Некорректный отпечаток ключа VPS.")
    decoded = base64.b64decode(value[7:] + "=", validate=True)
    if base64.b64encode(decoded).decode().rstrip("=") != value[7:]:
        raise ValueError("Неканонический отпечаток ключа VPS.")
    return value


def endpoint(host, port):
    return f"[{hostname(host)}]:{port}"


def parse(raw):
    if len(raw) > LIMIT:
        raise ValueError("Объявление маршрутов превышает 64 КиБ.")
    obj = json.loads(raw.decode("utf-8"), object_pairs_hook=unique_fields)
    if (not isinstance(obj, dict) or set(obj) != {"version", "routes"}
            or type(obj["version"]) is not int or obj["version"] != 1
            or not isinstance(obj["routes"], list) or len(obj["routes"]) > 32):
        raise ValueError("Некорректное или неподдерживаемое объявление маршрутов.")
    ids, addresses = set(), set()
    for r in obj["routes"]:
        if (not isinstance(r, dict) or set(r) != {"id", "host", "port", "forward_host", "forward_port", "sha256"}
                or not isinstance(r["id"], str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", r["id"])
                or any(type(r[k]) is not int or not 1 <= r[k] <= 65535 for k in ("port", "forward_port"))
                or r["forward_host"] not in ("127.0.0.1", "::1")):
            raise ValueError("Некорректная запись резервного маршрута.")
        r["host"] = hostname(r["host"])
        fingerprint(r["sha256"])
        address = endpoint(r["host"], r["port"])
        if r["id"] in ids or address in addresses:
            raise ValueError("Повтор идентификатора или адреса VPS.")
        ids.add(r["id"])
        addresses.add(address)
    return obj["routes"]


def read_offer(client):
    raw = transfers.read_optional_sftp_file(client, FILE, LIMIT)
    return parse(raw) if raw is not None else None


def describe_changes(old, new):
    before = {r["id"]: r for r in old}
    after = {r["id"]: r for r in new}
    parts = []
    def display(r):
        return f"{r['host']}:{r['port']} → {r['forward_host']}:{r['forward_port']} {r['sha256']}"

    for name in sorted(before.keys() | after.keys()):
        if before.get(name) == after.get(name):
            continue
        if name not in before:
            parts.append(f"добавлен {name} ({display(after[name])})")
        elif name not in after:
            parts.append(f"удалён {name} ({display(before[name])})")
        else:
            parts.append(f"изменён {name} ({display(before[name])} → {display(after[name])})")
    return ", ".join(parts) or "изменился порядок маршрутов: " + ", ".join(after)


class RouteWithdrawn(ValueError):
    """Решение сохранено, но прежний канал больше не разрешён."""


class OfferUnavailable(Exception):
    """Временный сбой SSH или получения объявления."""


def known_fingerprints(primary, host, port):
    import paramiko

    explicit = getattr(primary, "known_hosts", None)
    keys = paramiko.HostKeys()
    try:
        keys.load(explicit or str(Path.home() / ".ssh" / "known_hosts"))
    except FileNotFoundError:
        if explicit:
            raise
        return set()
    name = host if port == 22 else endpoint(host, port)
    return {"SHA256:" + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")
            for key in (keys.lookup(name) or {}).values()}


def allowed(choice, route, routes):
    return choice == "primary" or any(
        choice == "peer:" + r["id"] and (r["host"], r["port"]) == (route.host, route.port)
        and r["sha256"] == route.expected_sha256
        and (r["forward_host"], r["forward_port"]) == (route.target_host, route.target_port)
        for r in routes
    )


class PeerRoutes:
    def __init__(self, args, folder, primary):
        self.primary = primary
        self.mode = getattr(args, "peer_routes", None)
        self.confirm = getattr(args, "confirm_peer_key", None) or []
        if self.confirm and self.mode != "accept":
            raise ValueError("--confirm-peer-key требует --peer-routes=accept.")
        self.logins = {}
        for host, port, user, key in getattr(args, "peer_login", None) or []:
            if not port.isdecimal() or not 0 < int(port) < 65536 or not user or not key:
                raise ValueError("Для --peer-login нужны адрес, порт, пользователь и ключ.")
            address = endpoint(host, int(port))
            if address in self.logins:
                raise ValueError(f"Данные входа для {address} заданы дважды.")
            self.logins[address] = user, str(Path(key).expanduser())
        self.target = json.dumps([args.host, args.port, args.user])
        folder.mkdir(parents=True, mode=0o700, exist_ok=True)
        self.path = folder / "peer-routes.sqlite3"
        fd = os.open(self.path, os.O_CREAT | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0), 0o600)
        os.close(fd)
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("CREATE TABLE IF NOT EXISTS peers (target TEXT PRIMARY KEY, routes TEXT, history TEXT, last TEXT)")

    def snapshot(self, db):
        row = db.execute("SELECT routes, history, last FROM peers WHERE target=?", (self.target,)).fetchone()
        return (json.loads(row[0]), json.loads(row[1]), row[2]) if row else ([], {}, "")

    def candidates(self):
        with closing(sqlite3.connect(self.path)) as db:
            routes, _, last = self.snapshot(db)
        choices = [("primary", self.primary)]
        for r in routes:
            addr = endpoint(r["host"], r["port"])
            login = self.logins.get(addr)
            if login:
                user, key = login
                choices.append(("peer:" + r["id"], Route(r["host"], r["port"], user, r["forward_host"],
                    r["forward_port"], key, None, False, r["sha256"])))
        return sorted(choices, key=lambda pair: pair[0] != last)

    def connected(self, client, choice, *, probe_timeout=10):
        import paramiko

        offer = None
        if self.mode != "ignore":
            try:
                offer = read_offer(client)
            except Exception as exc:
                # intermediary_identity проверяет активность и аутентификацию
                # обоих SSH-соединений, в том числе после закрытия канала SFTP.
                if not client.intermediary_identity():
                    raise OfferUnavailable("Потеряно SSH-соединение при чтении списка VPS.") from exc
                if isinstance(exc, transfers.SFTPHandshakeClosed):
                    if self.mode is not None or choice != "primary":
                        raise OfferUnavailable("Канал SFTP закрыт до согласования версии для списка VPS.") from exc
                    if not client.check_reply(probe_timeout):
                        raise OfferUnavailable("Нет ответа SSH после закрытия канала SFTP.") from exc
                    # Явный маршрут не зависит от поддержки объявлений.
                    # None оставляет прежний список и историю ключей на месте.
                elif isinstance(exc, TimeoutError):
                    raise OfferUnavailable("Истёк срок чтения списка VPS по SFTP.") from exc
                elif isinstance(exc, (EOFError, ConnectionError, paramiko.SSHException)):
                    raise OfferUnavailable("Обрыв при чтении списка VPS по SFTP.") from exc
                else:
                    raise
        identity = client.intermediary_identity()
        if not identity:
            raise OfferUnavailable("Нет подтверждённого SSH-соединения через посредника.")
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            routes, history, _ = self.snapshot(db)
            # Ручной --via-host допускает в том числе локальные SSH-имена,
            # которые нельзя поместить в объявление v1.
            try:
                addr = endpoint(client.route.host, client.route.port)
            except ValueError:
                if choice != "primary":
                    raise
                addr = "manual:" + client.route.host + ":" + str(client.route.port)
            if not allowed(choice, client.route, routes):
                raise RouteWithdrawn("Разрешение на выбранный маршрут изменилось во время подключения.")
            actual = identity["remote_host_key_sha256"]
            history.setdefault(addr, actual)
            if offer is not None:
                for r in offer:
                    address = endpoint(r["host"], r["port"])
                    previous = {history.get(address), history.get("id:" + r["id"])}
                    if address not in history:
                        known = known_fingerprints(self.primary, r["host"], r["port"])
                        if r["sha256"] not in known:
                            previous.update(known)
                    if address == addr:
                        previous.add(actual)
                    for old in sorted(previous - {None, r["sha256"]}):
                        if self.mode != "accept" or [r["id"], old, r["sha256"]] not in self.confirm:
                            raise ValueError(f"Смена ключа {r['id']}: {old} → {r['sha256']}. "
                                             "Требуется отдельное подтверждение --confirm-peer-key.")
                if routes != offer and self.mode != "accept":
                    raise ValueError("Изменения списка VPS: " + describe_changes(routes, offer)
                                     + ". Укажите --peer-routes=accept или ignore.")
                routes = offer
                for r in routes:
                    history[endpoint(r["host"], r["port"])] = r["sha256"]
                    history["id:" + r["id"]] = r["sha256"]
            valid = allowed(choice, client.route, routes)
            db.execute("INSERT OR REPLACE INTO peers VALUES (?, ?, ?, ?)",
                       (self.target, json.dumps(routes), json.dumps(history), choice if valid else ""))
        if not valid:
            raise RouteWithdrawn("Принятый список больше не разрешает текущий маршрут.")
