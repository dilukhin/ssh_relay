"""Решения оператора и границы доверия для предложений маршрутов."""
import base64
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import patch

import ssh_relay_peer_routes as peers


def digest(s):
    return "SHA256:" + base64.b64encode(hashlib.sha256(s.encode()).digest()).decode().rstrip("=")


def record(name):
    return dict(id=name, host=name.lower()+".example", port=22, forward_host="::1",
                forward_port=22022, sha256=digest(name))


class PeerPolicyTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory()
        self.addCleanup(folder.cleanup)
        self.folder = Path(folder.name)
        self.args = SimpleNamespace(host="pc", port=22, user="operator")
        self.primary = SimpleNamespace(host="manual.example", port=22)
        self.client = SimpleNamespace(route=self.primary, intermediary_identity=lambda: {
            "remote_host_key_sha256": digest("manual")})
        self.a, self.b, self.c = (record(x) for x in "ABC")

    def exchange(self, offer, mode=None, confirm=None):
        self.args.peer_routes = mode
        self.args.confirm_peer_key = [confirm] if confirm else []
        p = peers.PeerRoutes(self.args, self.folder, self.primary)
        with patch.object(peers, "read_offer", return_value=offer):
            p.connected(self.client, "primary")
        return p

    def test_ignore_skips_read_and_rechecks_route(self):
        self.args.peer_login = [["b.example", "22", "local-user", "local-key"]]
        self.exchange([self.b], "accept")
        manager = self.exchange(None, "ignore")
        candidate = dict(manager.candidates())["peer:B"]
        connecting = SimpleNamespace(route=candidate, intermediary_identity=lambda: {
            "remote_host_key_sha256": self.b["sha256"]})
        with patch.object(peers, "read_offer") as read:
            manager.connected(self.client, "primary")
            manager.connected(connecting, "peer:B")
            read.assert_not_called()
        self.exchange([], "accept")
        with patch.object(peers, "read_offer") as read, self.assertRaises(peers.RouteWithdrawn):
            manager.connected(connecting, "peer:B")
        read.assert_not_called()

    def test_handshake_eof_requires_live_primary_and_preserves_history(self):
        manager = self.exchange([self.a], "accept")
        manager.mode = None
        with patch.object(peers, "read_offer", side_effect=peers.transfers.SFTPHandshakeClosed):
            self.client.check_reply = lambda timeout: False
            with self.assertRaisesRegex(peers.OfferUnavailable, "Нет ответа SSH"):
                manager.connected(self.client, "primary")
            self.client.check_reply = lambda timeout: True
            manager.connected(self.client, "primary")
            with self.assertRaises(peers.OfferUnavailable):
                manager.connected(self.client, "peer:A")
        self.exchange([self.a])
        with self.assertRaisesRegex(ValueError, "Смена ключа"):
            self.exchange([dict(self.a, sha256=digest("new"))], "accept")

    def test_closed_channel_is_distinct_from_protocol_error(self):
        from contextlib import nullcontext
        import paramiko

        transfers = peers.transfers
        channel = SimpleNamespace(closed=True)
        for request_error, init_error, expected in (
            (paramiko.SSHException("Channel closed."), None, transfers.SFTPHandshakeClosed),
            (None, OSError("Socket is closed"), transfers.SFTPHandshakeClosed),
            (None, paramiko.SSHException("Incompatible sftp protocol"), paramiko.SSHException),
            (TimeoutError(), None, TimeoutError),
        ):
            with self.subTest(request=request_error, init=init_error), patch.object(
                    transfers, "_transfer_channel", return_value=nullcontext(channel)), patch.object(
                    transfers, "_request_sftp", side_effect=request_error), patch.object(
                    paramiko, "SFTPClient", side_effect=init_error), self.assertRaises(expected):
                peers.read_offer(self.client)

    def test_operator_decisions_persist(self):
        with self.assertRaisesRegex(ValueError, "добавлен A"):
            self.exchange([self.a, self.b])
        self.exchange([self.a, self.b], "ignore")
        self.exchange([self.a, self.b], "accept")
        self.exchange([self.a, self.b])
        with self.assertRaisesRegex(ValueError, "удалён B.*добавлен C"):
            self.exchange([self.a, self.c])
        self.exchange([self.a, self.c], "ignore")
        self.exchange(None, "accept")
        self.exchange([self.a, self.b])
        self.exchange([self.a, self.c], "accept")
        with self.assertRaisesRegex(ValueError, "удалён"):
            self.exchange([])
        self.exchange([], "accept")
        self.exchange([])

    def test_rotation_survives_removal_and_rename(self):
        self.exchange([self.a], "accept")
        self.exchange([], "accept")
        changed = dict(self.a, id="renamed", sha256=digest("new"))
        with self.assertRaisesRegex(ValueError, "Смена ключа"):
            self.exchange([changed], "accept")
        self.exchange([changed], "ignore")
        wrong = ["renamed", digest("other"), changed["sha256"]]
        with self.assertRaisesRegex(ValueError, "Смена ключа"):
            self.exchange([changed], "accept", wrong)
        self.exchange([changed], "accept", ["renamed", self.a["sha256"], changed["sha256"]])
        self.exchange([changed])

    def test_target_isolation_and_local_credential_binding(self):
        self.args.peer_login = [["b.example", "22", "local-user", "local-key"]]
        manager = self.exchange([self.a, self.b], "accept")
        choices = dict(manager.candidates())
        self.assertEqual({"primary","peer:B"}, set(choices))
        self.assertEqual("local-user", choices["peer:B"].user)
        self.args.host = "other-pc"
        with self.assertRaisesRegex(ValueError, "добавлен B"):
            self.exchange([self.b])

    def test_old_manual_alias_remains_usable(self):
        self.primary.host = "my_local_vps"
        self.exchange(None)

    def test_revoked_candidate_during_connection_is_rejected(self):
        self.args.peer_login = [["b.example", "22", "local-user", "local-key"]]
        manager = self.exchange([self.b], "accept")
        candidate = dict(manager.candidates())["peer:B"]
        self.exchange([], "accept")
        connecting = SimpleNamespace(route=candidate, intermediary_identity=lambda: {
            "remote_host_key_sha256": self.b["sha256"]})
        with patch.object(peers, "read_offer", return_value=[self.b]), self.assertRaisesRegex(ValueError, "Разрешение"):
            manager.connected(connecting, "peer:B")
        self.exchange([])

    def test_invalid_offer_and_read_failure_preserve_state(self):
        p = self.exchange([self.a], "accept")
        for raw in [b"", b'{"version":1,"version":1,"routes":[]}', b'x'*65537,
                    json.dumps({"version":True,"routes":[]}).encode(),
                    json.dumps({"version":1,"routes":[self.b,self.b]}).encode(),
                    json.dumps({"version":1,"routes":[dict(self.b, user="unexpected")]}).encode()]:
            with self.subTest(raw=raw[:40]), self.assertRaises(ValueError):
                peers.parse(raw)
        with patch.object(peers, "read_offer", side_effect=PermissionError), self.assertRaises(PermissionError):
            p.connected(self.client, "primary")
        self.exchange([self.a])

    def test_known_hosts_first_offer_and_explicit_rotation(self):
        import paramiko
        key = paramiko.RSAKey.generate(2048)
        known = paramiko.HostKeys()
        self.primary.known_hosts = str(self.folder / "via_hosts")
        self.b["port"] = 2200
        known.add(known.hash_host("[b.example]:2200"), key.get_name(), key)
        known.save(self.primary.known_hosts)
        old = "SHA256:" + base64.b64encode(hashlib.sha256(key.asbytes()).digest()).decode().rstrip("=")
        with self.assertRaisesRegex(ValueError, "Смена ключа"):
            self.exchange([self.b], "accept")
        self.exchange([self.b], "accept", ["B", old, self.b["sha256"]])
        self.exchange([self.b])

    def test_active_route_withdrawn_or_rotated_by_current_offer(self):
        self.args.peer_login = [["b.example", "22", "local-user", "local-key"]]
        for offer in ([], [dict(self.b, sha256=digest("new"))]):
            manager = self.exchange([self.b], "accept")
            manager.confirm = [["B", self.b["sha256"], digest("new")]]
            candidate = dict(manager.candidates())["peer:B"]
            connecting = SimpleNamespace(route=candidate, intermediary_identity=lambda: {
                "remote_host_key_sha256": self.b["sha256"]})
            with patch.object(peers, "read_offer", return_value=offer), self.assertRaises(peers.RouteWithdrawn):
                manager.connected(connecting, "peer:B")
            self.exchange(offer)
            self.assertNotIn(candidate, dict(manager.candidates()).values())

    def test_offer_timeout_distinct_from_invalid_offer(self):
        p = self.exchange([self.a], "accept")
        for error in (TimeoutError(), EOFError(), ConnectionResetError()):
            with patch.object(peers, "read_offer", side_effect=error), self.assertRaises(peers.OfferUnavailable):
                p.connected(self.client, "primary")
        self.exchange([self.a])
