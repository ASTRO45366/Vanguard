"""Regressions for: deep-scan rule parity, host-approved paks in deep scans, tag takeover protection,
and an optional check against real cheat/clean pak samples."""
import copy
import hashlib
import io
import os
from pathlib import Path
import time
import unittest
from unittest.mock import patch

import test_vanguard as tv   # reuse its loaded server/scanner and synthetic-pak builder
from rules_guard import full_rules_only

scanner, server, pak = tv.scanner, tv.server, tv.pak


class DeepParityTests(unittest.TestCase):
    def deep(self, blob):
        return scanner.analyze_stream(io.BytesIO(blob), len(blob), "x.pak", scanner.PROFILE_DEEP)

    def test_deep_rules_are_never_weaker_than_pak_scan(self):
        # A hidden or deleted stat-edit pak must not pass a Deep scan that Pak Scan would reject.
        self.assertTrue(set(scanner.PATH_PATTERNS) <= set(scanner.DEEP_PATH_PATTERNS))
        self.assertTrue(set(scanner.CONTENT_PATTERNS) <= set(scanner.DEEP_CONTENT_PATTERNS))


    def test_deep_scan_does_not_hash_clean_files_when_nothing_is_approved(self):
        blob = pak(["Example/skin.uasset"], 11)
        with patch.dict(scanner.TRUSTED_UTILITY_PAKS, {}, clear=True):
            self.assertIsNone(self.deep(blob)["sha256"])


class TagTakeoverTests(unittest.TestCase):
    def setUp(self):
        with server.lobbies_lock:
            server.lobbies.clear()
            server.auth = server.VanguardAuth(tv.TEST_SECRET)
        self.lob = server.new_lobby("Takeover test")
        self.client = server.app.test_client()
        no_device = patch.dict(tv.scanner_ns, {"device_id": lambda: ""})   # address-based identity (see test_vanguard)
        no_device.start()
        self.addCleanup(no_device.stop)

    def open_from(self, ip, name="ASTRO"):
        channel = scanner.SecureChannel()

        def post(url, body, timeout=4):
            r = self.client.post("/api/session", json=copy.deepcopy(body), environ_base={"REMOTE_ADDR": ip})
            if r.status_code != 200:
                import urllib.error
                raise urllib.error.HTTPError(url, r.status_code, str(r.get_json()), {}, None)
            return r.get_json()

        channel._post = post
        channel.open(name, self.lob["join_code"])
        return channel

    def refused(self, ip, name="ASTRO"):
        import urllib.error
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self.open_from(ip, name)
        return ctx.exception.code

    def test_active_tag_cannot_be_taken_over_from_another_connection(self):
        first = self.open_from("198.51.100.1")
        self.assertEqual(self.refused("203.0.113.9"), 409)
        # the real player's session is untouched
        self.assertIn(first.sid, server.auth.sessions)
        self.assertEqual(server.auth.by_name[(self.lob["id"], "ASTRO")], first.sid)

    def test_same_connection_may_reconnect(self):
        first = self.open_from("198.51.100.1")
        second = self.open_from("198.51.100.1")
        self.assertNotEqual(first.sid, second.sid)
        self.assertNotIn(first.sid, server.auth.sessions)

    def test_other_tags_are_unaffected(self):
        self.open_from("198.51.100.1", "ASTRO")
        self.assertTrue(self.open_from("203.0.113.9", "BOB").secure)

    def test_tag_can_be_reclaimed_once_the_original_goes_quiet_or_stops(self):
        first = self.open_from("198.51.100.1")
        server.auth.sessions[first.sid].last_seen = time.time() - server.TAKEOVER_GRACE - 1
        self.assertTrue(self.open_from("203.0.113.9").secure)       # silent too long: player gone / new connection
        third = self.open_from("203.0.113.9")                        # now that connection owns it
        server.auth.sessions[third.sid].closed = True                # stopped cleanly
        self.assertTrue(self.open_from("192.0.2.77").secure)


if __name__ == "__main__":
    unittest.main()


