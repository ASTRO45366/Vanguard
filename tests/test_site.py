"""Public landing page and scanner download."""
import hashlib
import os
import tempfile
import unittest
from unittest.mock import patch

import test_vanguard as tv

server = tv.server


class SiteTests(unittest.TestCase):
    def setUp(self):
        with server.lobbies_lock:
            server.lobbies.clear()
        self.client = server.app.test_client()

    def test_landing_explains_the_tool_and_offers_hosting(self):
        with patch.object(server, "DOWNLOAD_URL", ""), patch.object(server, "CLIENT_EXE_CANDIDATES", []):
            page = self.client.get("/").get_data(as_text=True)
        for text in ("The first anti-cheat for My Hero Ultra Rumble tournaments", "Cosmetic mods stay", "How it works",
                     "What the scanner checks", "Privacy", 'action="/lobby/create"', "3 of 3 lobbies available"):
            self.assertIn(text, page)
        self.assertNotIn('href="/download"', page)          # no download configured: no dead button
        self.assertIn("Get the scanner from your tournament host", page)

    def test_hosting_from_the_landing_page_still_creates_a_lobby(self):
        r = self.client.post("/lobby/create", data={"name": "Winter Cup"})
        self.assertEqual(r.status_code, 302)
        self.assertTrue(r.headers["Location"].startswith("/lobby/"))

    def test_full_site_disables_hosting_and_says_why(self):
        for i in range(server.MAX_LOBBIES):
            server.new_lobby(f"L{i}")
        page = self.client.get("/").get_data(as_text=True)
        self.assertIn("disabled", page)
        r = self.client.post("/lobby/create", data={"name": "x"})
        self.assertEqual(r.status_code, 409)
        self.assertIn("lobbies are in use", r.get_data(as_text=True))

    def test_download_link_redirects_only_to_https(self):
        with patch.object(server, "CLIENT_EXE_CANDIDATES", []):
            with patch.object(server, "DOWNLOAD_URL", "https://example.com/MHUR_Scanner.exe"):
                r = self.client.get("/download")
                self.assertEqual(r.status_code, 302)
                self.assertEqual(r.headers["Location"], "https://example.com/MHUR_Scanner.exe")
                self.assertIn('href="/download"', self.client.get("/").get_data(as_text=True))
            with patch.object(server, "DOWNLOAD_URL", "javascript:alert(1)"):
                self.assertEqual(self.client.get("/download").status_code, 404)
            with patch.object(server, "DOWNLOAD_URL", ""):
                self.assertEqual(self.client.get("/download").status_code, 404)

    def test_download_serves_a_local_exe(self):
        with tempfile.TemporaryDirectory() as tmp:
            exe = os.path.join(tmp, "MHUR_Scanner.exe")
            with open(exe, "wb") as f:
                f.write(b"MZ test")
            with patch.object(server, "DOWNLOAD_URL", ""), \
                    patch.object(server, "CLIENT_EXE_CANDIDATES", [os.path.join(tmp, "missing.exe"), exe]):
                r = self.client.get("/download")
                self.assertEqual(r.status_code, 200)
                self.assertEqual(r.data, b"MZ test")
                self.assertIn("attachment", r.headers["Content-Disposition"])
                self.assertIn("MHUR_Scanner.exe", r.headers["Content-Disposition"])
                r.close()

    def test_landing_shows_the_real_screenshots_and_they_are_cached(self):
        page = self.client.get("/").get_data(as_text=True)
        self.assertIn('src="/assets/scanner.webp"', page)
        self.assertIn('src="/assets/dashboard.webp"', page)
        self.assertNotIn("shot-log", page)                  # the old hand-drawn mock is gone
        r = self.client.get("/assets/scanner.webp")
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.mimetype, "image/webp")
        self.assertIn("max-age=86400", r.headers["Cache-Control"])
        r.close()
        self.assertEqual(self.client.get("/").headers["Cache-Control"], "no-store")

    def test_assets_cannot_escape_their_folder(self):
        for name in ("../server.py", "..%2Fserver.py", "server.py", "x.exe", "SCANNER.webp", ".env"):
            self.assertEqual(self.client.get("/assets/" + name).status_code, 404, name)

    def test_landing_hides_screenshots_that_are_missing(self):
        with patch.object(server, "ASSETS_DIR", tempfile.gettempdir() + "/no-such-folder"):
            page = self.client.get("/").get_data(as_text=True)
        self.assertNotIn("/assets/", page)

    def test_pages_send_a_content_security_policy(self):
        csp = self.client.get("/").headers["Content-Security-Policy"]
        self.assertIn("frame-ancestors 'none'", csp)
        self.assertIn("object-src 'none'", csp)


class DashboardTests(unittest.TestCase):
    def setUp(self):
        with server.lobbies_lock:
            server.lobbies.clear()
        self.client = server.app.test_client()
        self.lob = server.new_lobby("Winter Cup")
        self.url = "/lobby/" + self.lob["id"]

    def test_private_link_is_hidden_until_the_host_asks(self):
        page = self.client.get(self.url).get_data(as_text=True)
        masked = page.split('id="plink"', 1)[1].split("</code>", 1)[0]
        visible = masked.split(">", 1)[1]
        self.assertNotIn(self.lob["id"], visible)          # what is drawn on screen
        self.assertIn("\u2022", visible)
        self.assertIn(f'{server.TOURNAMENT_URL.rstrip("/")}/lobby/{self.lob["id"]}', page)   # Copy/Show still work
        self.assertNotIn("http://localhost", page)

    def test_empty_lobby_tells_the_host_what_to_do(self):
        page = self.client.get(self.url).get_data(as_text=True)
        self.assertIn("No players yet", page)
        self.assertIn(self.lob["join_code"], page)

    def test_statuses_are_shown_in_plain_words(self):
        cases = {
            "GUARD ACTIVE (CLEAR)": ("Protected", "", "ok"),
            "DISQUALIFIED (ILLEGAL MOD DETECTED)": ("Disqualified", "Illegal mod detected", "bad"),
            "UNVERIFIED (no_liveness_proof, clock_skew)": ("Unverified", "Scanner stopped proving it is running, PC clock is out of sync", "warn"),
            "INITIALIZING...": ("Starting", "Checking mods", "busy"),
            "DISCONNECTED": ("Disconnected", "", "off"),
            "SOMETHING NEW": ("Something new", "", "idle"),
            "": ("Unknown", "", "idle"),
        }
        for raw, expected in cases.items():
            self.assertEqual(server.friendly_status(raw), expected, raw)

    def test_disqualified_players_are_listed_first(self):
        lob = self.lob
        now = server.time.time()
        lob["players"]["198.51.100.1"] = {"name": "Alpha", "status": "GUARD ACTIVE (CLEAR)", "timer": "00:10:00", "last_seen": now}
        lob["flagged"]["198.51.100.2"] = {"name": "Zed", "tag": "zed", "reason": "ILLEGAL MOD DETECTED",
                                          "flagged_at": "21:00:00", "timer": "00:05:00"}
        rows, counts = server._lobby_rows_sorted(lob)
        self.assertEqual([r["name"] for r in rows], ["Zed", "Alpha"])
        self.assertEqual(counts, {"ok": 1, "bad": 1, "other": 0})
        page = self.client.get(self.url).get_data(as_text=True)
        self.assertLess(page.index(">Zed<"), page.index(">Alpha<"))
        self.assertIn("Revoke ban", page)

    def test_ended_lobby_page(self):
        r = self.client.get("/lobby/does-not-exist")
        self.assertEqual(r.status_code, 404)
        self.assertIn("This lobby isn't running", r.get_data(as_text=True))

    def test_returning_to_the_dashboard_extends_the_deadline(self):
        with patch.object(server.time, "monotonic", return_value=self.lob["host_seen"] + 299):
            self.assertEqual(self.client.get(self.url).status_code, 200)
        with patch.object(server.time, "monotonic", return_value=self.lob["host_seen"] + 299):
            self.assertIs(server.find_lobby_by_join_code(self.lob["join_code"]), self.lob)
        with patch.object(server.time, "monotonic", return_value=self.lob["host_seen"] + 300):
            self.assertIsNone(server.find_lobby_by_join_code(self.lob["join_code"]))
            self.assertEqual(self.client.get(self.url).status_code, 404)
            self.assertEqual(self.client.post(self.url + "/presence").status_code, 404)

    def test_player_report_and_background_tab_keep_the_host_present(self):
        key = "198.51.100.1"
        self.lob["reports"][key] = {"name": "Alpha"}
        detail_url = self.url + "/player/" + server.pid_of(key)
        for method, path, status in (("GET", detail_url, 200), ("POST", self.url + "/presence", 204)):
            check_in = self.lob["host_seen"] + 299
            with patch.object(server.time, "monotonic", return_value=check_in):
                response = self.client.open(path, method=method)
            self.assertEqual(response.status_code, status)
            if method == "GET":
                self.assertIn(self.url + "/presence", response.get_data(as_text=True))
            self.assertEqual(self.lob["host_seen"], check_in)

    def test_empty_lobby_expires_after_twenty_minutes_even_with_host_present(self):
        created = self.lob["activity_seen"]
        for elapsed in (240, 480, 720, 960, 1199):
            with patch.object(server.time, "monotonic", return_value=created + elapsed):
                self.assertEqual(self.client.get(self.url).status_code, 200)
        with patch.object(server.time, "monotonic", return_value=created + 1200):
            self.assertEqual(self.client.get(self.url).status_code, 404)
            self.assertIsNone(server.find_lobby_by_join_code(self.lob["join_code"]))

    def test_roster_change_resets_empty_lobby_timer(self):
        created = self.lob["activity_seen"]
        for elapsed in (240, 480, 720, 960):
            with patch.object(server.time, "monotonic", return_value=created + elapsed):
                self.assertEqual(self.client.post(self.url + "/presence").status_code, 204)
        with patch.object(server.time, "monotonic", return_value=created + 1199):
            response = self.client.post(self.url + "/roster", json={"tags": "Alpha"})
            self.assertEqual(response.status_code, 200)
            self.assertEqual(self.lob["activity_seen"], created + 1199)
        with patch.object(server.time, "monotonic", return_value=created + 1200):
            self.assertEqual(self.client.get(self.url).status_code, 200)


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        with server.lobbies_lock:
            server.lobbies.clear()
        self.client = server.app.test_client()

    def create(self, ip="198.51.100.5", **headers):
        return self.client.post("/lobby/create", data={"name": "Cup"}, headers=headers,
                                environ_base={"REMOTE_ADDR": ip})

    def test_landing_has_the_claims_download_and_ko_fi(self):
        with tempfile.TemporaryDirectory() as tmp:
            exe = os.path.join(tmp, "MHUR_Scanner.exe")
            with open(exe, "wb") as f:
                f.write(b"MZ" + b"\0" * (3 * 1048576))
            with patch.object(server, "DOWNLOAD_URL", ""), patch.object(server, "CLIENT_EXE_CANDIDATES", [exe]):
                page = self.client.get("/").get_data(as_text=True)
                digest = hashlib.sha256(open(exe, "rb").read()).hexdigest()
        self.assertIn("The first anti-cheat for My Hero Ultra Rumble tournaments", page)
        self.assertIn("Tested on <strong>35 real MHUR cheat mods</strong>. It caught all 35.", page)
        self.assertEqual(page.count('href="/download"'), 2)                       # header + hero
        self.assertIn("Free for Windows 10 and 11, 3 MB.", page)
        self.assertIn(digest, page)                                              # players can verify the file
        self.assertIn('<a class="btn btn-line" href="https://ko-fi.com/astro0real" target="_blank" rel="noopener noreferrer">Donate</a>', page)
        self.assertIn("Donate on Ko-fi", page)

    def test_donate_link_must_be_https(self):
        with patch.object(server, "DONATE_URL", "javascript:alert(1)"):
            page = self.client.get("/").get_data(as_text=True)
        self.assertNotIn("javascript:", page)
        self.assertNotIn("Donate on Ko-fi", page)

    def test_one_open_lobby_per_address(self):
        self.assertEqual(self.create().status_code, 302)
        again = self.create()
        self.assertEqual(again.status_code, 429)
        self.assertIn("You already have a lobby open", again.get_data(as_text=True))
        self.assertEqual(self.create(ip="203.0.113.9").status_code, 302)          # someone else can still host
        self.assertEqual(len(server.lobbies), 2)
        self.assertNotIn("198.51.100.5", repr(list(server.lobbies.values())))     # the address itself is not stored

    def test_other_websites_cannot_post(self):
        self.assertEqual(self.create(Origin="https://evil.example").status_code, 403)
        self.assertEqual(self.create(**{"Sec-Fetch-Site": "cross-site", "Origin": "null"}).status_code, 403)
        self.assertEqual(self.create(**{"Sec-Fetch-Site": "same-site"}).status_code, 403)
        self.assertFalse(server.lobbies)
        # What Brave/Chrome really send for the site's own Host button (no-referrer policy -> Origin null)
        self.assertEqual(self.create(**{"Sec-Fetch-Site": "same-origin", "Origin": "null"}).status_code, 302)
        server.lobbies.clear()
        self.assertEqual(self.create(Origin="http://localhost").status_code, 302)  # our own page (test host)
        lob = next(iter(server.lobbies.values()))
        r = self.client.post(f"/lobby/{lob['id']}/close", headers={"Origin": "https://evil.example"})
        self.assertEqual(r.status_code, 403)
        self.assertIn(lob["id"], server.lobbies)

    def test_search_engines_see_the_home_page_but_not_lobbies(self):
        home = self.client.get("/")
        self.assertNotIn("X-Robots-Tag", home.headers)
        self.create()
        lob = next(iter(server.lobbies.values()))
        self.assertEqual(self.client.get("/lobby/" + lob["id"]).headers["X-Robots-Tag"], "noindex, nofollow")
        robots = self.client.get("/robots.txt").get_data(as_text=True)
        self.assertIn("Disallow: /lobby/", robots)
        self.assertNotIn(lob["id"], robots)

    def test_security_headers(self):
        h = self.client.get("/").headers
        self.assertIn("max-age=31536000", h["Strict-Transport-Security"])
        self.assertEqual(h["X-Frame-Options"], "DENY")
        self.assertEqual(h["X-Content-Type-Options"], "nosniff")
        self.assertIn("frame-ancestors 'none'", h["Content-Security-Policy"])
        self.assertIn("camera=()", h["Permissions-Policy"])


if __name__ == "__main__":
    unittest.main()
