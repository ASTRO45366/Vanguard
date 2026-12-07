"""Pausing the website download (the Download button kill switch)."""
import os
import tempfile
import unittest
from unittest.mock import patch

import test_vanguard as tv

server = tv.server


class DownloadPauseTests(unittest.TestCase):
    def setUp(self):
        with server.lobbies_lock:
            server.lobbies.clear()
        self.client = server.app.test_client()
        server._paused_cache.update(at=0.0, val=False)       # drop the 2-second cache between tests

    def _with_exe(self, tmp):
        exe = os.path.join(tmp, "MHUR_Scanner.exe")
        with open(exe, "wb") as f:
            f.write(b"MZ test")
        return patch.object(server, "CLIENT_EXE_CANDIDATES", [exe])

    def test_flag_file_hides_the_button_and_pauses_the_download(self):
        with tempfile.TemporaryDirectory() as tmp, self._with_exe(tmp), \
                patch.object(server, "DOWNLOAD_URL", ""):
            flag = os.path.join(tmp, "downloads-paused")
            with patch.object(server, "DOWNLOAD_PAUSED_FILE", flag), patch.object(server, "_DOWNLOAD_ENV_OFF", False):
                # not paused: button shows, file downloads
                self.assertIn('href="/download"', self.client.get("/").get_data(as_text=True))
                r = self.client.get("/download"); self.assertEqual(r.status_code, 200); r.close()
                # paused: button gone, friendly page, lobby hosting untouched
                open(flag, "w").close()
                server._paused_cache.update(at=0.0, val=False)
                page = self.client.get("/").get_data(as_text=True)
                self.assertNotIn('href="/download"', page)
                self.assertIn("update is on the way", page)
                self.assertIn('action="/lobby/create"', page)
                r = self.client.get("/download")
                self.assertEqual(r.status_code, 503)
                self.assertIn("paused for an update", r.get_data(as_text=True))

    def test_env_switch_pauses_even_without_a_flag_file(self):
        with tempfile.TemporaryDirectory() as tmp, self._with_exe(tmp), \
                patch.object(server, "DOWNLOAD_URL", ""), patch.object(server, "_DOWNLOAD_ENV_OFF", True):
            self.assertTrue(server.downloads_paused())
            self.assertEqual(self.client.get("/download").status_code, 503)
            self.assertNotIn('href="/download"', self.client.get("/").get_data(as_text=True))

    def test_pause_also_hides_an_external_download_url(self):
        with patch.object(server, "CLIENT_EXE_CANDIDATES", []), \
                patch.object(server, "DOWNLOAD_URL", "https://example.com/MHUR_Scanner.exe"), \
                patch.object(server, "_DOWNLOAD_ENV_OFF", True):
            self.assertEqual(self.client.get("/download").status_code, 503)
            self.assertNotIn('href="/download"', self.client.get("/").get_data(as_text=True))

    def test_hosting_a_lobby_still_works_while_paused(self):
        with patch.object(server, "_DOWNLOAD_ENV_OFF", True):
            r = self.client.post("/lobby/create", data={"name": "Cup"}, headers={"Sec-Fetch-Site": "same-origin"})
            self.assertEqual(r.status_code, 302)


if __name__ == "__main__":
    unittest.main()
