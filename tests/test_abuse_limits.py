"""Lobby abuse limits and build-secret rotation on the server."""
import hashlib
import hmac
import secrets
import time
import unittest
from unittest.mock import patch

import test_vanguard as tv

server = tv.server
TEST_SECRET = tv.TEST_SECRET
OLD_SECRET = b"previous-release-key-for-tests-only-0000000"
SAME_SITE = {"Sec-Fetch-Site": "same-origin"}
LOCAL = "127.0.0.1"                 # the Flask test client's address


def start_body(code, secret=TEST_SECRET, name="Player", dev=None):
    cn, ts, ver = secrets.token_hex(16), int(time.time()), "test"
    msg = f"start|{name}|{cn}|{ts}|{ver}|{code}" + (f"|{dev}" if dev else "")
    body = {"name": name, "cn": cn, "ts": ts, "ver": ver, "code": code,
            "proof": hmac.new(secret, msg.encode(), hashlib.sha256).hexdigest()}
    if dev:
        body["dev"] = dev
    return body


class Base(unittest.TestCase):
    def setUp(self):
        with server.lobbies_lock:
            server.lobbies.clear()
            server.auth = server.VanguardAuth(TEST_SECRET)
        for name in ("CREATE_LIMIT", "JOIN_LIMIT", "FAILED_JOIN_LIMIT"):
            fresh = server.RateLimiter(getattr(server, name).limit, getattr(server, name).window)
            p = patch.object(server, name, fresh)
            p.start()
            self.addCleanup(p.stop)
        self.client = server.app.test_client()

    def limit(self, **values):
        """Switch limits on for one test: limit(JOIN_LIMIT=3, PLAYERS_PER_ADDRESS=2, ...)."""
        for name, value in values.items():
            if name.endswith("_LIMIT"):
                window = getattr(server, name).window
                p = patch.object(server, name, server.RateLimiter(value, window))
            else:
                p = patch.object(server, name, value)
            p.start()
            self.addCleanup(p.stop)

    def join(self, code, **kw):
        return self.client.post("/api/session", json=start_body(code, **kw))


class RateLimiterTests(unittest.TestCase):
    def test_window_slides(self):
        now = [100.0]
        rl = server.RateLimiter(2, 60, clock=lambda: now[0])
        self.assertTrue(rl.hit("a"))
        self.assertTrue(rl.hit("a"))
        self.assertFalse(rl.hit("a"))
        self.assertTrue(rl.hit("b"))                      # other keys are independent
        now[0] += 61
        self.assertTrue(rl.hit("a"))

    def test_attempts_over_the_limit_do_not_extend_the_block(self):
        now = [0.0]
        rl = server.RateLimiter(1, 10, clock=lambda: now[0])
        rl.hit("a")
        for _ in range(50):
            now[0] += 0.1
            rl.hit("a")
        now[0] = 10.5
        self.assertTrue(rl.hit("a"))

    def test_zero_disables(self):
        rl = server.RateLimiter(0, 10)
        self.assertTrue(all(rl.hit("a") for _ in range(100)))

    def test_table_stays_bounded(self):
        rl = server.RateLimiter(5, 3600, max_keys=100)
        for i in range(1000):
            rl.hit(str(i))
        self.assertLessEqual(len(rl.hits), 100)


class JoinTests(Base):
    def test_lobby_codes_cannot_be_probed_without_a_real_build(self):
        lob = server.new_lobby("Cup")
        forged = b"not-the-release-key-but-long-enough-000000"
        for code in (lob["join_code"], "ZZZZZ9"):
            r = self.join(code, secret=forged)
            self.assertEqual(r.status_code, 403)                     # same answer whether the code exists or not
            self.assertIn("no longer accepted", r.get_json()["error"])

    def test_repeated_failures_are_blocked(self):
        self.limit(FAILED_JOIN_LIMIT=3)
        lob = server.new_lobby("Cup")
        for _ in range(3):
            self.assertEqual(self.join("ZZZZZ9").status_code, 404)
        r = self.join(lob["join_code"])                               # even the right code, for a while
        self.assertEqual(r.status_code, 429)
        self.assertIn("Wait 10 minutes", r.get_json()["error"])

    def test_join_flood_is_limited(self):
        self.limit(JOIN_LIMIT=2)
        lob = server.new_lobby("Cup")
        self.assertEqual(self.join(lob["join_code"], name="A").status_code, 200)
        self.assertEqual(self.join(lob["join_code"], name="B").status_code, 200)
        self.assertEqual(self.join(lob["join_code"], name="C").status_code, 429)

    def test_players_per_connection_are_capped(self):
        self.limit(PLAYERS_PER_ADDRESS=2)
        lob = server.new_lobby("Cup")
        addr = server.pid_of("addr|" + LOCAL)
        now = time.time()
        for i in range(2):
            lob["players"][f"d:{i:032x}"] = {"name": f"P{i}", "status": "", "timer": "", "last_seen": now,
                                            "guarded": True, "addr": addr}
        r = self.join(lob["join_code"], name="P9", dev="f" * 32)
        self.assertEqual(r.status_code, 403)
        self.assertIn("internet connection", r.get_json()["error"])
        # someone already connected keeps their slot (restarting the scanner)
        self.assertEqual(self.join(lob["join_code"], name="P0", dev=f"{0:032x}").status_code, 200)
        # players from another connection are not affected
        lob["players"]["d:" + "e" * 32] = {"name": "X", "last_seen": now, "guarded": True, "addr": "other"}
        self.assertFalse(server._address_is_full(lob, "d:" + "a" * 32, "other"))


class LobbyLifetimeTests(Base):
    def age(self, lob, **seconds_ago):
        now = time.monotonic()
        for field, ago in seconds_ago.items():
            lob[field] = now - ago

    def test_lobby_held_open_from_one_connection_closes(self):
        self.limit(SOLO_IDLE_SECONDS=45 * 60)
        lob = server.new_lobby("Cup")
        lob["players"]["d:" + "a" * 32] = {"name": "Me", "last_seen": time.time(), "guarded": True, "addr": "one"}
        self.age(lob, crowd_seen=44 * 60)
        self.assertIsNotNone(server.get_lobby(lob["id"]))
        self.assertIn("Only one internet connection", server.lobby_notice(lob))
        self.age(lob, crowd_seen=46 * 60)
        self.assertIsNone(server.get_lobby(lob["id"]))

    def test_players_from_two_connections_keep_it_open(self):
        self.limit(SOLO_IDLE_SECONDS=45 * 60)
        lob = server.new_lobby("Cup")
        now = time.time()
        lob["players"]["a"] = {"name": "A", "last_seen": now, "guarded": True, "addr": "one"}
        lob["players"]["b"] = {"name": "B", "last_seen": now, "guarded": True, "addr": "two"}
        self.age(lob, crowd_seen=50 * 60)
        self.assertIsNotNone(server.get_lobby(lob["id"]))
        self.assertEqual(server.lobby_notice(lob), "")

    def test_hard_lifetime(self):
        self.limit(LOBBY_MAX_SECONDS=10 * 3600)
        lob = server.new_lobby("Cup")
        self.age(lob, created=10 * 3600 - 30 * 60)
        self.assertIn("10-hour limit", server.lobby_notice(lob))
        self.assertIn("30 minutes", server.lobby_notice(lob))
        self.age(lob, created=10 * 3600 + 1)
        self.assertIsNone(server.get_lobby(lob["id"]))

    def test_notice_is_shown_on_the_dashboard(self):
        self.limit(SOLO_IDLE_SECONDS=45 * 60)
        lob = server.new_lobby("Cup")
        self.age(lob, crowd_seen=40 * 60)
        page = self.client.get(f"/lobby/{lob['id']}").get_data(as_text=True)
        self.assertIn('data-live="notice"', page)
        self.assertIn("closes in 5 minutes", page)


class CreateLimitTests(Base):
    def test_lobby_creation_is_rate_limited(self):
        self.limit(CREATE_LIMIT=2, LOBBIES_PER_ADDRESS=0)
        for _ in range(2):
            self.assertEqual(self.client.post("/lobby/create", data={"name": "Cup"}, headers=SAME_SITE).status_code, 302)
            with server.lobbies_lock:
                server.lobbies.clear()
        r = self.client.post("/lobby/create", data={"name": "Cup"}, headers=SAME_SITE)
        self.assertEqual(r.status_code, 429)
        self.assertIn("several lobbies in the last hour", r.get_data(as_text=True))


class SecretRotationTests(Base):
    def test_previous_release_works_until_its_deadline(self):
        lob = server.new_lobby("Cup")
        server.auth = server.VanguardAuth(TEST_SECRET, previous=OLD_SECRET, previous_until=time.time() + 60)
        self.assertEqual(self.join(lob["join_code"], secret=OLD_SECRET, name="Old").status_code, 200)
        self.assertEqual(self.join(lob["join_code"], secret=TEST_SECRET, name="New").status_code, 200)
        server.auth.accepted[1] = (OLD_SECRET, time.time() - 1)          # deadline passed
        r = self.join(lob["join_code"], secret=OLD_SECRET, name="Old2")
        self.assertEqual(r.status_code, 403)
        self.assertIn("no longer accepted", r.get_json()["error"])

    def test_revoked_or_missing_previous_is_never_accepted(self):
        auth = server.VanguardAuth(TEST_SECRET, previous=OLD_SECRET, previous_until=time.time() - 1)
        self.assertEqual(len(auth.accepted), 1)
        self.assertEqual(len(server.VanguardAuth(TEST_SECRET, previous=b"short", previous_until=time.time() + 60).accepted), 1)
        self.assertEqual(len(server.VanguardAuth(TEST_SECRET, previous=TEST_SECRET, previous_until=time.time() + 60).accepted), 1)

    def test_session_key_follows_the_secret_that_signed(self):
        lob = server.new_lobby("Cup")
        server.auth = server.VanguardAuth(TEST_SECRET, previous=OLD_SECRET, previous_until=time.time() + 60)
        body = start_body(lob["join_code"], secret=OLD_SECRET)
        resp = self.client.post("/api/session", json=body).get_json()
        key = hmac.new(OLD_SECRET, bytes.fromhex(resp["sn"]) + bytes.fromhex(body["cn"]), hashlib.sha256).digest()
        expect = hmac.new(key, f"start|{resp['sid']}|{resp['chal']}".encode(), hashlib.sha256).hexdigest()
        self.assertEqual(resp["mac"], expect)


if __name__ == "__main__":
    unittest.main()
