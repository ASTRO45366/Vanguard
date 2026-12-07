"""Server side: game-file comparison between players, and players who drop out mid-match."""
import os
import time
import unittest
import unittest.mock

import test_identity as ti

server = ti.server
DIGEST_A, DIGEST_B = "a" * 64, "b" * 64


def game(digest, state="done"):
    return {"state": state, "digest": digest if state == "done" else "",
            "files": [["herovsgame-windowsnoeditor.pak", 6819582082, digest]] if state == "done" else []}


class Base(ti.Base):
    def join_with(self, name, device, digest=DIGEST_A, ip=None):
        p = ti.Player(self, name, device, ip or f"198.51.100.{len(self.lob['players']) + 20}").open()
        p.beat(game=game(digest))
        return p

    def row(self, name):
        rows, _ = server._lobby_rows_sorted(self.lob)
        return next(r for r in rows if r["name"] == name)

    def key(self, name):
        return next(k for k, v in self.lob["players"].items() if v["name"] == name)


class GameFileTests(Base):
    def test_fingerprint_is_stored_and_shown_on_the_report(self):
        self.join_with("ASTRO", "a" * 32)
        self.assertEqual(self.lob["reports"][self.key("ASTRO")]["game"]["digest"], DIGEST_A)
        page = self.client.get(f"{self.url}/player/{self.pid('ASTRO')}").get_data(as_text=True)
        self.assertIn("Game files", page)
        self.assertIn("No other players to compare with yet", page)

    def test_odd_one_out_is_marked_for_the_host(self):
        self.join_with("ASTRO", "a" * 32)
        self.join_with("Kirin", "b" * 32)
        self.join_with("Rook", "c" * 32, digest=DIGEST_B)
        check = server.game_file_check(self.lob)
        self.assertEqual(check[self.key("Rook")], ("warn", "Different from most players"))
        self.assertEqual(check[self.key("ASTRO")], ("ok", "Same as 1 other player"))
        rook = self.row("Rook")
        self.assertEqual((rook["label"], rook["css"]), ("Needs a look", "warn"))
        self.assertEqual(self.row("ASTRO")["label"], "Protected")
        page = self.page()
        self.assertIn("Needs a look", page)
        self.assertIn("Game files: different from most players", page)

    def test_two_players_who_differ_are_both_marked(self):
        self.join_with("ASTRO", "a" * 32)
        self.join_with("Rook", "c" * 32, digest=DIGEST_B)
        check = server.game_file_check(self.lob)
        self.assertEqual({v for v in check.values()}, {("warn", "Different from other players")})

    def test_everyone_matching_is_fine(self):
        for i, name in enumerate(("A1", "B2", "C3")):
            self.join_with(name, str(i) * 32)
        self.assertEqual({v[0] for v in server.game_file_check(self.lob).values()}, {"ok"})

    def test_checking_and_missing_states(self):
        p = ti.Player(self, "ASTRO", "a" * 32, "198.51.100.40").open()
        p.beat(game=game("", state="checking"))
        self.assertEqual(server.game_file_check(self.lob)[self.key("ASTRO")], ("busy", "Checking"))
        p.beat(game=game("", state="missing"))
        self.assertEqual(server.game_file_check(self.lob)[self.key("ASTRO")], ("warn", "Could not be checked"))

    def test_bad_game_data_is_refused(self):
        p = ti.Player(self, "ASTRO", "a" * 32).open()
        for bad in ({"state": "done", "digest": "nothex", "files": []}, {"state": "weird", "digest": "", "files": []},
                    {"state": "done", "digest": DIGEST_A, "files": [["x", -1, DIGEST_A]]},
                    {"state": "done", "digest": DIGEST_A, "files": [["x", 1, DIGEST_A]] * 9}, "text"):
            with self.assertRaises(ti.urllib.error.HTTPError) as ctx:
                p.beat(game=bad)
            self.assertEqual(ctx.exception.code, 400)
            p.channel.pending = None


class LostContactTests(Base):
    def go_quiet(self, name, seconds):
        self.lob["players"][self.key(name)]["last_seen"] = time.time() - seconds

    def test_guarded_player_who_goes_quiet_shows_lost_contact(self):
        self.join_with("ASTRO", "a" * 32)
        self.go_quiet("ASTRO", 30)
        row = self.row("ASTRO")
        self.assertEqual((row["label"], row["css"]), ("Lost contact", "warn"))
        self.assertEqual(row["last_seen_str"], "Since")                 # the time itself is shown in the viewer's clock
        self.assertTrue(row["seen_ts"])
        report = self.client.get(f"{self.url}/player/{self.pid('ASTRO')}").get_data(as_text=True)
        self.assertIn("Lost contact", report)

    def test_lost_players_stay_listed_but_people_who_just_left_do_not(self):
        self.join_with("ASTRO", "a" * 32)
        self.join_with("Idle", "b" * 32)
        self.lob["players"][self.key("Idle")]["guarded"] = False          # never started Live Guard
        self.go_quiet("ASTRO", 10 * 60)
        self.go_quiet("Idle", 10 * 60)
        server._reap_stale_players(self.lob)
        self.assertEqual([p["name"] for p in self.lob["players"].values()], ["ASTRO"])
        self.go_quiet("ASTRO", server.LOST_KEEP_SECONDS + 1)
        server._reap_stale_players(self.lob)
        self.assertFalse(self.lob["players"])

    def test_reconnect_is_recorded_for_the_host(self):
        p = self.join_with("ASTRO", "a" * 32)
        self.go_quiet("ASTRO", 135)
        p.beat()
        rep = self.lob["reports"][self.key("ASTRO")]
        self.assertEqual(len(rep["gaps"]), 1)
        self.assertAlmostEqual(rep["gaps"][0][1], 135, delta=2)
        self.assertEqual([s for _, s in rep["history"][-2:]][0], "LOST CONTACT")
        self.assertTrue(rep["history"][-1][1].startswith("RECONNECTED"))
        row = self.row("ASTRO")
        self.assertEqual(row["label"], "Protected")
        self.assertIn("Went offline 1", row["note"])
        report = self.client.get(f"{self.url}/player/{self.pid('ASTRO')}").get_data(as_text=True)
        self.assertIn("Went offline during the match (1)", report)
        self.assertIn("Back online \u00b7 Was offline for 2m 1", report)

    def test_short_heartbeat_jitter_is_not_a_gap(self):
        p = self.join_with("ASTRO", "a" * 32)
        self.go_quiet("ASTRO", 5)
        p.beat()
        self.assertNotIn("gaps", self.lob["reports"][self.key("ASTRO")])

    def test_lost_players_do_not_keep_an_empty_lobby_alive(self):
        self.join_with("ASTRO", "a" * 32)
        self.go_quiet("ASTRO", 5 * 60)                                   # still listed as lost contact...
        self.lob["host_seen"] = time.monotonic()
        self.lob["activity_seen"] = time.monotonic() - server.EMPTY_IDLE_SECONDS - 1
        self.assertIsNone(server.get_lobby(self.lob["id"]))              # ...but nobody is live, so it is empty


class CapacityTests(Base):
    def test_lost_contact_rows_do_not_block_a_substitute(self):
        with unittest.mock.patch.object(server, "MAX_LOBBY_PLAYERS", 2):
            self.join_with("ASTRO", "a" * 32)
            self.join_with("Kirin", "b" * 32)
            self.assertEqual(ti.Player(self, "Sub", "c" * 32, "198.51.100.90").refused(), 403)      # full
            self.lob["players"][self.key("Kirin")]["last_seen"] = time.time() - 120             # Kirin drops mid-match
            self.join_with("Sub", "c" * 32, ip="198.51.100.90")                                  # substitute gets in
            self.assertEqual(self.row("Kirin")["label"], "Lost contact")                         # Kirin still listed
            self.assertIn("2 of 2 players connected", self.page())
            self.assertEqual(ti.Player(self, "Late", "d" * 32, "198.51.100.91").refused(), 403)   # full again

    @unittest.skipIf("VANGUARD_MAX_LOBBY_PLAYERS" in os.environ or "VANGUARD_MAX_LOBBIES" in os.environ,
                     "limits overridden in .env / environment")
    def test_defaults_match_the_free_server(self):
        self.assertEqual((server.MAX_LOBBIES, server.MAX_LOBBY_PLAYERS), (3, 24))
        self.assertEqual(server.MAX_SESSIONS, 144)


class WordingTests(unittest.TestCase):
    def test_new_statuses_in_plain_words(self):
        self.assertEqual(server.friendly_status("LOST CONTACT"), ("Lost contact", "Stopped reporting in the middle of Live Guard", "warn"))
        self.assertEqual(server.friendly_status("RECONNECTED (135s offline)"), ("Back online", "Was offline for 2m 15s", "idle"))
        self.assertEqual([server._duration(s) for s in (5, 75, 3725)], ["5s", "1m 15s", "1h 02m"])


if __name__ == "__main__":
    unittest.main()
