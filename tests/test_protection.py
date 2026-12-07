"""Cheat-tool detection, cheat drivers, the game-file fingerprint and process protection (scanner side)."""
import os
import struct
import tempfile
import threading
import types
import unittest
from pathlib import Path
from unittest.mock import patch

import test_vanguard as tv
from rules_guard import full_rules_only

scanner, scanner_ns = tv.scanner, tv.scanner_ns


def fake_proc(name, exe=""):
    return types.SimpleNamespace(info={"name": name, "exe": exe}, exe=lambda: exe)


class ProcessTests(unittest.TestCase):
    def inspect(self, name, exe, strings=()):
        monitor = scanner.ProcessMonitor([], "")
        hard, warn = [], []
        with patch.dict(scanner_ns, {"exe_version_strings": lambda path: list(strings), "sha256_file": lambda *a, **k: None}):
            monitor._inspect(fake_proc(name, exe), name.lower(), hard, warn)      # scan_processes lowercases names
        return hard, warn


class WindowTitleTests(unittest.TestCase):
    def judge(self, owner, title, genuine=True):
        monitor = scanner.ProcessMonitor([], "")
        hard, warn = [], []
        proc = types.SimpleNamespace(name=lambda: owner, exe=lambda: rf"C:\Apps\{owner}")
        api = types.SimpleNamespace(Process=lambda pid: proc)
        with patch.dict(scanner_ns, {"psutil": api, "genuine_program": lambda path: genuine}):
            matched = monitor._judge_title(42, title, 1, hard, warn)
        return matched, hard, warn

    def test_browser_tab_about_a_cheat_is_not_a_cheat(self):
        owners = ("browser-a.exe", "Browser-B.exe", "chatapp.exe")
        titles = ("Some Tool 7.5 download - Browser A", "Other Tool explained - video")
        with patch.dict(scanner_ns, {"TITLE_IGNORE_OWNERS": {"browser-a", "browser-b", "chatapp"},
                                     "CHEAT_TOOL_FRAGMENTS": {"sometool": ("hard", "Some Tool"),
                                                              "othertool": ("hard", "Other Tool")}}):
            for owner in owners:
                self.assertEqual(self.judge(owner, titles[0]), (True, [], []), owner)
            self.assertEqual(self.judge("browser-a.exe", titles[1]), (True, [], []))

    def test_cheat_renamed_to_a_browser_is_not_excused(self):
        # A trusted name only counts for a genuine (signed / Windows-folder) program.
        with patch.dict(scanner_ns, {"TITLE_IGNORE_OWNERS": {"browser-a"},
                                     "CHEAT_TOOL_FRAGMENTS": {"sometool": ("hard", "Some Tool")}}):
            matched, hard, warn = self.judge("browser-a.exe", "Some Tool 7.5", genuine=False)
        self.assertTrue(matched)
        self.assertEqual(hard, [])
        self.assertEqual(warn[0][0], "TOOL FOR HOST REVIEW")
        self.assertIn("unsigned program named browser-a.exe", warn[0][1])


    def test_own_window_and_normal_titles_are_ignored(self):
        monitor = scanner.ProcessMonitor([], "")
        with patch.dict(scanner_ns, {"CHEAT_TOOL_FRAGMENTS": {"sometool": ("hard", "Some Tool")}}):
            self.assertFalse(monitor._judge_title(1, "Some Tool", 1, [], []))      # own pid
        self.assertFalse(monitor._judge_title(5, "My Hero Ultra Rumble", 1, [], []))


class DriverTests(unittest.TestCase):
    @staticmethod
    def module_list(names):
        raw = bytearray(struct.pack("<II", len(names), 0))
        for name in names:
            path = (r"\SystemRoot\System32\drivers" + "\\").encode()
            entry = bytearray(296)
            struct.pack_into("<H", entry, 38, len(path))
            full = path + name.encode()
            entry[40:40 + len(full)] = full
            raw += entry
        return bytes(raw)

    def test_module_list_parser(self):
        self.assertEqual(scanner.parse_module_list(self.module_list(["ntoskrnl.exe", "Example.sys"])), ["ntoskrnl.exe", "example.sys"])
        self.assertEqual(scanner.parse_module_list(struct.pack("<II", 5, 0)), [])          # truncated buffer


    @unittest.skipIf(os.name == "nt", "on Windows the real driver list is returned")
    def test_not_windows_means_no_drivers_and_no_crash(self):
        self.assertEqual(scanner.loaded_driver_names(), [])


class PreflightTests(unittest.TestCase):
    def run_preflight(self, procs, strings=None, drivers=()):
        api = types.SimpleNamespace(process_iter=lambda attrs: procs)
        with patch.dict(scanner_ns, {"psutil": api, "loaded_driver_names": lambda: list(drivers),
                                     "exe_version_strings": lambda path: (strings or {}).get(path, [])}):
            return scanner.find_running_cheat_tools()


    def test_live_guard_refuses_to_start_while_a_tool_runs(self):
        gui = object.__new__(scanner.ModernAntiCheat)
        gui.rt = scanner.RuntimeState()
        gui.after = lambda delay, fn, *args: fn(*args)
        aborted, opened = [], []
        gui._abort_guard_start = aborted.append
        with patch.dict(scanner_ns, {"find_running_cheat_tools": lambda: ["Some Tool (st.exe)"]}), \
                patch.object(scanner.SecureChannel, "open", lambda *a: opened.append(a)):
            gui._live_guard_startup_thread("C:\\Paks", "ASTRO", "ABC123")
        self.assertEqual(opened, [])                       # never even connects to the lobby
        self.assertIn("Some Tool (st.exe)", aborted[0])
        self.assertIn("restart your PC", aborted[0])


class GameFileTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name) / "My Hero Ultra Rumble" / "HerovsGame" / "Content" / "Paks"
        self.root.mkdir(parents=True)
        (self.root / "HerovsGame-WindowsNoEditor.pak").write_bytes(b"P" * 5_000_000)
        (self.root / "HerovsGame-WindowsNoEditor.sig").write_bytes(b"S" * 1000)

    def tearDown(self):
        self.tmp.cleanup()

    def fp(self, **kw):
        return scanner.fingerprint_game_files(str(self.root), bytes_per_sec=None, **kw)

    def test_fingerprint_is_stable_and_changes_with_the_files(self):
        first = self.fp()
        self.assertEqual(first["state"], "done")
        self.assertEqual([f[0] for f in first["files"]], ["herovsgame-windowsnoeditor.pak", "herovsgame-windowsnoeditor.sig"])
        self.assertEqual(first, self.fp())
        with open(self.root / "HerovsGame-WindowsNoEditor.pak", "r+b") as f:
            f.seek(4_000_000)
            f.write(b"X")                                    # one byte changed deep inside the file
        self.assertNotEqual(first["digest"], self.fp()["digest"])

    def test_missing_files_and_cancel(self):
        self.assertEqual(scanner.fingerprint_game_files(self.tmp.name, bytes_per_sec=None)["state"], "missing")
        stop = threading.Event()
        stop.set()
        self.assertIsNone(self.fp(cancel=stop))

    def test_speed_cap_is_respected(self):
        sleeps, now = [], [100.0]

        def nap(seconds):
            sleeps.append(seconds)
            now[0] += seconds
        clock = types.SimpleNamespace(monotonic=lambda: now[0], sleep=nap)
        with patch.dict(scanner_ns, {"time": clock}):
            scanner.fingerprint_game_files(str(self.root), bytes_per_sec=1_000_000)
        self.assertAlmostEqual(sum(sleeps), 5, delta=0.5)      # 5 MB at 1 MB/s
        self.assertLessEqual(max(sleeps), 0.5)

    def test_paks_root_is_found_from_a_mods_subfolder(self):
        mods = self.root / "~mods"
        mods.mkdir()
        self.assertEqual(Path(scanner.official_paks_root(str(mods))), self.root)
        self.assertEqual(scanner.official_paks_root(self.tmp.name), self.tmp.name)

    def test_official_file_names_are_only_trusted_in_the_paks_root(self):
        mods = self.root / "~mods"
        mods.mkdir()
        (mods / "HerovsGame-WindowsNoEditor.pak").write_bytes(b"cheat")
        (mods / "Skin_P.pak").write_bytes(b"skin")
        scanned = []
        gui = object.__new__(scanner.ModernAntiCheat)
        gui.rt = scanner.RuntimeState()
        gui.scan_cancel = threading.Event()
        gui.log = lambda message: None
        gui.set_progress = lambda *args: None

        def pool(paths, *args, **kwargs):
            scanned.extend(paths)
            return {p: {"verdict": "CLEAN", "reasons": [], "size": 1} for p in paths}
        with patch.dict(scanner_ns, {"run_scan_pool": pool}):
            gui.perform_deep_scan(str(self.root))
        names = sorted(os.path.relpath(p, self.root) for p in scanned)
        self.assertEqual(names, [os.path.join("~mods", "HerovsGame-WindowsNoEditor.pak"), os.path.join("~mods", "Skin_P.pak")])

    def test_background_check_fills_in_the_result_and_stops_with_the_guard(self):
        gui = object.__new__(scanner.ModernAntiCheat)
        gui.rt = scanner.RuntimeState()
        gui._guard_stop, gui._guard_gen, gui.monitoring = threading.Event(), 1, True
        logs = []
        gui.log = logs.append
        gui._game_check_thread(str(self.root), 1)          # 5 MB at the normal speed cap: a few hundredths of a second
        self.assertEqual(gui.rt.game["state"], "done")
        self.assertIn("Game files checked", logs[-1])
        gui.rt.game = None
        gui._guard_stop.set()                                  # guard stopped meanwhile: nothing is reported
        gui._game_check_thread(str(self.root), 1)
        self.assertEqual(gui.rt.game["state"], "checking")
        self.assertEqual(len(logs), 1)

    def test_game_fingerprint_rides_in_the_signed_heartbeat(self):
        gui = object.__new__(scanner.ModernAntiCheat)
        gui.rt = scanner.RuntimeState()
        gui.current_status, gui.exe_sha, gui.worker = "INITIALIZING...", "", None
        gui.guard_start_mono, gui.stopwatch_running = 0, False
        gui.rt.game = self.fp()
        payload = gui._build_payload("ASTRO", "c" * 32)
        self.assertEqual(payload["game"]["digest"], gui.rt.game["digest"])


class ProcessProtectionTests(unittest.TestCase):
    @unittest.skipIf(os.name == "nt", "on Windows it really locks the test process")
    def test_off_windows_it_reports_not_applied_without_crashing(self):
        self.assertFalse(scanner.protect_own_process())

    def test_fingerprint_covers_the_new_checks(self):
        before = scanner.code_fingerprint()
        for name in ("match_cheat_tool", "loaded_driver_names", "fingerprint_game_files", "find_running_cheat_tools"):
            with patch.dict(scanner_ns, {name: lambda *a: None}):
                self.assertNotEqual(scanner.code_fingerprint(), before, name)
        for method in ("scan_drivers", "_judge_title"):
            with patch.object(scanner.ProcessMonitor, method, lambda *a: None):
                self.assertNotEqual(scanner.code_fingerprint(), before, method)


if __name__ == "__main__":
    unittest.main()
