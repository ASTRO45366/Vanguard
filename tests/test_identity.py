"""Device-based identity, bans that follow PC + tag, host roster and host bans."""
import copy
import hashlib
import hmac
import os
import secrets
import tempfile
import time
import types
import unittest
import urllib.error
from unittest.mock import patch

import test_vanguard as tv

scanner, scanner_ns, server = tv.scanner, tv.scanner_ns, tv.server
DEV_A, DEV_B, DEV_C = "a" * 32, "b" * 32, "c" * 32
HOME_IP = "198.51.100.7"          # one household / LAN address shared by several PCs


class Player:
    """A real scanner SecureChannel talking to the real Flask routes from a chosen PC and address."""

    def __init__(self, case, name, device, ip=HOME_IP):
        self.case, self.name, self.device, self.ip = case, name, device, ip
        self.channel = scanner.SecureChannel()
        self.channel._post = self.post
        self.last_body = None

    def post(self, url, body, timeout=4):
        self.last_body = copy.deepcopy(body)
        path = "/api/session" if url.endswith("/session") else "/api/ping"
        r = self.case.client.post(path, json=body, environ_base={"REMOTE_ADDR": self.ip})
        if r.status_code != 200:
            raise urllib.error.HTTPError(url, r.status_code, str(r.get_json()), {}, None)
        return r.get_json()

    def open(self):
        with patch.dict(scanner_ns, {"device_id": lambda: self.device}):
            self.channel.open(self.name, self.case.lob["join_code"])
        return self

    def refused(self):
        with self.case.assertRaises(urllib.error.HTTPError) as ctx:
            self.open()
        return ctx.exception.code

    def beat(self, **changes):
        def payload(chal):
            seq = self.channel.seq + 1
            p = dict(name=self.name, state="ACTIVE", status="GUARD ACTIVE (CLEAR)", timer="00:01:00",
                     cycles=seq, age_ms=100, gap_ms=0, manifest="a" * 64, sd="scan",
                     proof=self.channel.proof(chal, seq, "a" * 64, "scan"), flags=[])
            p.update(changes)
            return p
        return self.channel.send(payload)


class Base(unittest.TestCase):
    def setUp(self):
        with server.lobbies_lock:
            server.lobbies.clear()
            server.auth = server.VanguardAuth(tv.TEST_SECRET)
        self.lob = server.new_lobby("Identity test")
        self.client = server.app.test_client()
        self.url = "/lobby/" + self.lob["id"]

    def page(self):
        return self.client.get(self.url).get_data(as_text=True)

    def pid(self, name):
        key = next(k for k in set(self.lob["players"]) | set(self.lob["flagged"])
                   if (self.lob["players"].get(k) or self.lob["flagged"].get(k))["name"] == name)
        return server.pid_of(key)

    def join(self, name, device, ip=HOME_IP):
        p = Player(self, name, device, ip).open()
        p.beat()
        return p


class SharedAddressTests(Base):
    def test_two_pcs_behind_one_address_are_two_players(self):
        self.join("ASTRO", DEV_A)
        self.join("BOB", DEV_B)
        self.assertEqual(len(self.lob["players"]), 2)
        page = self.page()
        self.assertIn("ASTRO", page)
        self.assertIn("BOB", page)

    def test_banning_one_pc_does_not_ban_the_housemate(self):
        cheat = self.join("ASTRO", DEV_A)
        clean = self.join("BOB", DEV_B)
        self.assertEqual(cheat.beat(state="DQ", status="DISQUALIFIED (ILLEGAL MOD DETECTED)")["status"], "flagged")
        self.assertEqual(clean.beat()["status"], "success")
        self.assertEqual(len(self.lob["flagged"]), 1)
        self.assertIn("BOB", {p["name"] for p in self.lob["players"].values()})

    def test_clients_without_a_device_id_still_work_by_address(self):
        Player(self, "OLD", "", "203.0.113.4").open().beat()
        self.assertIn("203.0.113.4", self.lob["players"])

    def test_same_pc_may_reconnect_from_a_new_address_but_another_pc_may_not_take_the_tag(self):
        first = self.join("ASTRO", DEV_A, "198.51.100.1")
        self.assertEqual(Player(self, "ASTRO", DEV_B, "198.51.100.1").refused(), 409)   # other PC, same address
        self.assertIn(first.channel.sid, server.auth.sessions)
        self.assertTrue(Player(self, "ASTRO", DEV_A, "203.0.113.50").open().channel.secure)  # same PC, new address

    def test_device_id_is_signed_and_validated(self):
        p = Player(self, "ASTRO", DEV_A).open()
        body = dict(p.last_body, dev=DEV_B, cn=secrets.token_hex(16))
        self.assertEqual(self.client.post("/api/session", json=body).status_code, 403)   # proof no longer matches
        for bad in ("xyz", "A" * 31, 5):
            self.assertEqual(self.client.post("/api/session", json=dict(p.last_body, dev=bad)).status_code, 400)

    def test_pages_never_show_device_ids_or_addresses(self):
        self.join("ASTRO", DEV_A)
        detail = self.client.get(f"{self.url}/player/{self.pid('ASTRO')}").get_data(as_text=True)
        for text in (self.page(), detail):
            self.assertNotIn(DEV_A, text)
            self.assertNotIn(HOME_IP, text)


class BanTests(Base):
    def dq(self, player):
        return player.beat(state="DQ", status="DISQUALIFIED (ILLEGAL MOD DETECTED)")

    def test_ban_follows_the_pc_under_a_new_tag(self):
        self.dq(self.join("ASTRO", DEV_A))
        again = Player(self, "TotallyNew", DEV_A, "203.0.113.99").open()
        self.assertEqual(again.beat()["status"], "blacklisted")
        self.assertNotIn("TotallyNew", {p["name"] for p in self.lob["players"].values()})

    def test_ban_follows_the_tag_on_a_new_pc(self):
        self.dq(self.join("ASTRO", DEV_A))
        again = Player(self, "astro", DEV_C, "203.0.113.99").open()       # new PC, same tag (any capitals)
        self.assertEqual(again.beat()["status"], "blacklisted")
        self.assertFalse(self.lob["players"])

    def test_revoke_clears_pc_and_tag(self):
        self.dq(self.join("ASTRO", DEV_A))
        self.client.post(self.url + "/unban", json={"pid": self.pid("ASTRO")})
        self.assertFalse(self.lob["flagged"])
        self.assertEqual(Player(self, "ASTRO", DEV_A).open().beat()["status"], "success")

    def test_host_can_ban_and_revoke_a_player(self):
        player = self.join("ASTRO", DEV_A)
        other = self.join("BOB", DEV_B)
        r = self.client.post(self.url + "/ban", json={"pid": self.pid("ASTRO")})
        self.assertEqual(r.get_json()["status"], "banned")
        self.assertNotIn(player.channel.sid, server.auth.sessions)        # their live session is ended
        self.assertIn("BANNED BY HOST", self.page())
        self.assertEqual(Player(self, "ASTRO", DEV_A).open().beat()["status"], "blacklisted")
        self.assertEqual(other.beat()["status"], "success")
        self.client.post(self.url + "/unban", json={"pid": self.pid("ASTRO")})
        self.assertEqual(Player(self, "ASTRO", DEV_A).open().beat()["status"], "success")

    def test_host_ban_needs_this_lobbys_link_and_a_known_player(self):
        self.join("ASTRO", DEV_A)
        pid = self.pid("ASTRO")
        other = server.new_lobby("Other lobby")
        self.assertEqual(self.client.post(f"/lobby/{other['id']}/ban", json={"pid": pid}).get_json()["status"], "unchanged")
        self.assertEqual(self.client.post("/lobby/not-a-real-lobby/ban", json={"pid": pid}).status_code, 404)
        self.assertEqual(self.client.post(self.url + "/ban", json={"pid": "0" * 16}).get_json()["status"], "unchanged")
        self.assertFalse(self.lob["flagged"])


class RosterTests(Base):
    def set_roster(self, text):
        return self.client.post(self.url + "/roster", json={"tags": text})

    def test_no_roster_lets_anyone_with_the_code_in(self):
        self.assertTrue(Player(self, "Anyone", DEV_A).open().channel.secure)

    def test_roster_admits_only_listed_tags(self):
        self.assertEqual(self.set_roster("ASTRO\n  Bob  \n\nastro\nCara, Dan").get_json()["count"], 4)
        self.assertEqual(self.lob["roster"], ["ASTRO", "Bob", "Cara", "Dan"])
        self.assertTrue(Player(self, "astro", DEV_A).open().channel.secure)       # capitals don't matter
        self.assertEqual(Player(self, "Squatter", DEV_B).refused(), 403)
        self.assertEqual(len(server.auth.sessions), 1)

    def test_listed_players_show_until_they_connect(self):
        self.set_roster("ASTRO\nBob")
        self.join("ASTRO", DEV_A)
        page = self.page()
        self.assertEqual(page.count("NOT CONNECTED"), 1)
        self.assertIn("Bob", page)

    def test_clearing_the_roster_reopens_the_lobby(self):
        self.set_roster("ASTRO")
        self.set_roster("")
        self.assertTrue(Player(self, "Anyone", DEV_A).open().channel.secure)

    def test_roster_input_is_bounded_and_escaped(self):
        self.assertEqual(self.set_roster("x" * 9000).status_code, 400)
        self.assertEqual(self.set_roster(["a"]).status_code, 400)
        self.set_roster("\n".join(f"p{i}" for i in range(500)))
        self.assertEqual(len(self.lob["roster"]), server.MAX_LOBBY_RECORDS)
        self.set_roster("<script>alert(1)</script>")
        self.assertNotIn("<script>alert(1)</script>", self.page())
        self.assertEqual(self.client.post("/lobby/not-a-real-lobby/roster", json={"tags": "a"}).status_code, 404)


class DeviceIdTests(unittest.TestCase):
    def test_machine_id_is_hashed_and_stable(self):
        reg = types.SimpleNamespace(HKEY_LOCAL_MACHINE=1, KEY_READ=1, KEY_WOW64_64KEY=2, OpenKey=lambda *a: "k",
                                    QueryValueEx=lambda k, n: ("1234-RAW-GUID", 1), CloseKey=lambda k: None)
        with patch.dict(scanner_ns, {"winreg": reg}):
            first, second = scanner.device_id(), scanner.device_id()
        self.assertEqual(first, second)
        self.assertEqual(len(first), 32)
        self.assertNotIn("1234", first)
        self.assertEqual(first, hashlib.sha256(b"vanguard-device|1234-RAW-GUID").hexdigest()[:32])

    def test_file_fallback_persists_and_nothing_is_written_without_a_profile_folder(self):
        no_registry = patch.dict(scanner_ns, {"winreg": None})      # on Windows the registry id would win
        no_registry.start()
        self.addCleanup(no_registry.stop)
        with tempfile.TemporaryDirectory() as tmp:
            with patch.dict(os.environ, {"LOCALAPPDATA": tmp}):
                first = scanner.device_id()
                self.assertEqual(first, scanner.device_id())
                self.assertEqual(len(first), 32)
        env = {k: v for k, v in os.environ.items() if k != "LOCALAPPDATA"}
        with patch.dict(os.environ, env, clear=True):
            self.assertEqual(scanner.device_id(), "")


if __name__ == "__main__":
    unittest.main()
