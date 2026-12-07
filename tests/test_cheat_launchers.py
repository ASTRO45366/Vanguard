"""Cheat launchers that hide their pak outside the mods folder: pak folders and links, launcher folders,
mutexes, helper command lines, Steam launch options and the DNS cache. Placeholder rules only, except
the class marked @full_rules_only."""
import os
from pathlib import Path
import shutil
import tempfile
import types
import unittest
from unittest.mock import patch

from rules_guard import full_rules_only
from test_vanguard import scanner, scanner_ns, pak

RULES = {
    "CHEAT_FILE_NAMES": {"badlauncher.exe": "Bad launcher"},
    "CHEAT_ARTIFACTS": [("BadCache\\Deep", "Bad launcher cache", "cache"), ("BadLauncher", "Bad launcher data", "data")],
    "CHEAT_ARTIFACT_BLOB_EXTS": (".blob",),
    "CHEAT_MUTEXES": {"Local\\Bad_Mutex": "Bad launcher"},
    "CHEAT_CMDLINE_MARKERS": [(("--watch", "--link-path"), "Bad launcher helper")],
    "CHEAT_DOMAINS": {"bad-launcher.example": "Bad launcher server"},
    "SUSPICIOUS_LAUNCH_OPTIONS": ("-badoption",),
    "GAME_PROCESS_NAMES": {"game.exe"},
    "CHEAT_TOOL_FRAGMENTS": {}, "CHEAT_TOOL_EXACT": {}, "CHEAT_DRIVERS": {},
    "NAME_FLAGS": ("flaggedname",),
}
CAN_LINK = hasattr(os, "symlink")


def can_symlink():
    with tempfile.TemporaryDirectory() as d:
        try:
            os.symlink(d, os.path.join(d, "l"), target_is_directory=True)
            return True
        except (OSError, NotImplementedError):
            return False


SYMLINKS = can_symlink()


class Base(unittest.TestCase):
    def setUp(self):
        p = patch.dict(scanner_ns, RULES)
        p.start()
        self.addCleanup(p.stop)
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def write(self, rel, data=b"x"):
        path = self.tmp / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path


@unittest.skipUnless(SYMLINKS, "needs permission to create links")
class PakMountTests(Base):
    def game(self):
        base = self.tmp / "Game"
        (base / "HerovsGame" / "Content" / "Paks" / "~mods").mkdir(parents=True)
        (base / "HerovsGame" / "Content" / "Paks" / "HerovsGame-WindowsNoEditor.pak").write_bytes(b"official")
        return base

    def test_engine_paks_link_is_found_and_its_paks_are_scanned(self):
        base = self.game()
        hidden = self.tmp / "Hidden" / "Shader_1"
        hidden.mkdir(parents=True)
        (hidden / "~cheat_P.pak").write_bytes(b"pak")
        (base / "Engine" / "Content").mkdir(parents=True)
        os.symlink(hidden, base / "Engine" / "Content" / "Paks", target_is_directory=True)
        notes, extra, state = scanner.pak_mount_findings(str(base))
        text = "\n".join(n[2] for n in notes)
        self.assertIn("is a link to", text)
        self.assertIn("Shader_1", text)
        self.assertIn("folder the game also loads", text)
        self.assertEqual([os.path.basename(p) for p in extra], ["~cheat_P.pak"])
        self.assertTrue(str(extra[0]).startswith(str(base)))          # listed through the link
        self.assertTrue(all(n[0] == "REVIEW" and n[1] == "PAK FOLDER" for n in notes))

    def test_link_inside_official_paks_is_reported(self):
        base = self.game()
        elsewhere = self.tmp / "OtherDrive" / "mods"
        elsewhere.mkdir(parents=True)
        (elsewhere / "a_P.pak").write_bytes(b"pak")
        os.symlink(elsewhere, base / "HerovsGame" / "Content" / "Paks" / "~linked", target_is_directory=True)
        notes, extra, _ = scanner.pak_mount_findings(str(base))
        self.assertEqual(len(notes), 1)
        self.assertIn("~linked is a link to", notes[0][2])
        self.assertEqual([os.path.basename(p) for p in extra], ["a_P.pak"])

    def test_links_inside_the_scanned_mods_folder_are_not_scanned_twice(self):
        base = self.game()
        mods = base / "HerovsGame" / "Content" / "Paks" / "~mods"
        target = self.tmp / "store"
        target.mkdir()
        (target / "b_P.pak").write_bytes(b"pak")
        os.symlink(target, mods / "sub", target_is_directory=True)
        notes, extra, _ = scanner.pak_mount_findings(str(base), str(mods))
        self.assertEqual(len(notes), 1)                                  # still told to the host
        self.assertEqual(extra, [])                                      # the mods scan walks it already

    def test_state_changes_when_a_link_appears_or_a_pak_changes(self):
        base = self.game()
        before = scanner.pak_mount_findings(str(base))[2]
        self.assertEqual(scanner.pak_mount_findings(str(base))[2], before)       # stable
        hidden = self.tmp / "h"
        hidden.mkdir()
        (base / "Engine" / "Content").mkdir(parents=True)
        os.symlink(hidden, base / "Engine" / "Content" / "Paks", target_is_directory=True)
        after_link = scanner.pak_mount_findings(str(base))[2]
        self.assertNotEqual(after_link, before)
        (hidden / "x_P.pak").write_bytes(b"pak")
        self.assertNotEqual(scanner.pak_mount_findings(str(base))[2], after_link)


class PakMountPlainTests(Base):
    def test_real_engine_paks_folder_with_paks(self):
        base = self.tmp / "Game"
        (base / "HerovsGame" / "Content" / "Paks").mkdir(parents=True)
        self.write("Game/Engine/Content/Paks/extra_P.pak", b"pak")
        notes, extra, state = scanner.pak_mount_findings(str(base))
        self.assertEqual(len(notes), 1)
        self.assertIn("1 pak file(s) in", notes[0][2])
        self.assertEqual(len(extra), 1)

    def test_clean_game_has_nothing(self):
        base = self.tmp / "Game"
        (base / "HerovsGame" / "Content" / "Paks").mkdir(parents=True)
        notes, extra, state = scanner.pak_mount_findings(str(base))
        self.assertEqual((notes, extra), ([], []))
        self.assertEqual(state[0][0], "absent")
        self.assertEqual(scanner.pak_mount_findings(None), ([], [], ()))

    def test_relative_paths_in_the_host_report_never_crash(self):
        self.assertEqual(scanner._rel_or_full(os.path.join("a", "b", "c.pak"), "a"), os.path.join("b", "c.pak"))
        outside = os.path.abspath(os.path.join(os.sep, "elsewhere", "c.pak"))
        self.assertEqual(scanner._rel_or_full(outside, os.path.abspath("a")), outside)


class ModScanTests(Base):
    def test_mod_scan_also_scans_paks_outside_the_mods_folder(self):
        base = self.tmp / "Game"
        mods = base / "HerovsGame" / "Content" / "Paks" / "~mods"
        mods.mkdir(parents=True)
        (mods / "skin_P.pak").write_bytes(b"pak")
        extra = self.write("Game/Engine/Content/Paks/hidden_P.pak", b"pak")
        g = object.__new__(scanner.ModernAntiCheat)
        logs, scanned = [], []
        g.log = lambda m, level=None: logs.append(m)
        g.set_progress = lambda *a, **k: None
        g.scan_cancel = types.SimpleNamespace(is_set=lambda: False)
        g.rt = scanner.LiveRuntime() if hasattr(scanner, "LiveRuntime") else types.SimpleNamespace(
            lock=__import__("threading").Lock(), scan=None, scan_dirty=False)

        def pool(paths, prof, cancel=None, on_progress=None, workers=3):
            scanned.extend(paths)
            return {p: {"verdict": "VIOLATION" if "hidden" in p else "CLEAN", "sha256": "0" * 64, "size": 3,
                        "reasons": [("Gameplay Modification", "rule")], "note": ""} for p in paths}
        with patch.dict(scanner_ns, {"run_scan_pool": pool}):
            clean, manifest = g.perform_deep_scan(str(mods))
        self.assertFalse(clean)
        self.assertIn(str(extra), scanned)
        self.assertTrue(any("1 pak file(s) in" in m for m in logs))
        self.assertTrue(any("Also scanning a pak outside the mods folder" in m for m in logs))


class ArtifactTests(Base):
    def test_cache_with_a_staged_pak_is_a_problem_and_data_folder_is_review(self):
        local = self.tmp / "Local"
        self.write("Local/BadCache/Deep/Shader_abc/~x_P.pak", pak(["a/b.uasset"]))
        self.write("Local/BadCache/Deep/Blobs/blob_1.blob", b"encrypted")
        self.write("Local/BadLauncher/logs/launcher.log", b"log")
        with patch.dict(os.environ, {"LOCALAPPDATA": str(local)}):
            arts = scanner.cheat_artifacts()
        self.assertEqual([a["level"] for a in arts], ["cache", "data"])
        self.assertEqual([os.path.basename(p) for p in arts[0]["packages"]], ["~x_P.pak"])
        self.assertEqual(arts[0]["blobs"], 1)
        f = scanner.artifact_findings(arts)
        self.assertEqual([x[0] for x in f], ["VIOLATION", "REVIEW"])
        self.assertIn("cheat package on disk", f[0][2])
        self.assertIn("Bad launcher data on this PC", f[1][2])

    def test_renamed_package_in_the_cache_still_counts(self):
        local = self.tmp / "Local"
        self.write("Local/BadCache/Deep/Shader_x/readme.txt", pak(["a/b.uasset"]))
        with patch.dict(os.environ, {"LOCALAPPDATA": str(local)}):
            arts = scanner.cheat_artifacts()
        self.assertEqual(len(arts[0]["packages"]), 1)

    def test_blobs_only(self):
        local = self.tmp / "Local"
        self.write("Local/BadCache/Deep/Blobs/blob_1.blob", b"encrypted")
        with patch.dict(os.environ, {"LOCALAPPDATA": str(local)}):
            f = scanner.artifact_findings(scanner.cheat_artifacts())
        self.assertEqual(f[0][0], "VIOLATION")
        self.assertIn("1 downloaded cheat file(s)", f[0][2])

    def test_nothing_there(self):
        with patch.dict(os.environ, {"LOCALAPPDATA": str(self.tmp)}):
            self.assertEqual(scanner.cheat_artifacts(), [])


class ProcessSignalTests(Base):
    def test_mutex(self):
        self.assertEqual(scanner.running_cheat_mutexes(opener=lambda n: n == "Local\\Bad_Mutex"), ["Bad launcher"])
        self.assertEqual(scanner.running_cheat_mutexes(opener=lambda n: False), [])

    def test_helper_command_line(self):
        self.assertEqual(scanner.cheat_cmdline_hit(["x.exe", "--watch", "--link-path", "C:\\G"]), "Bad launcher helper")
        self.assertEqual(scanner.cheat_cmdline_hit('"x.exe" --WATCH --Link-Path "C:\\G"'), "Bad launcher helper")
        self.assertIsNone(scanner.cheat_cmdline_hit(["x.exe", "--watch"]))
        self.assertIsNone(scanner.cheat_cmdline_hit([]))

    def test_process_monitor(self):
        monitor = scanner.ProcessMonitor([], "")
        helper = types.SimpleNamespace(cmdline=lambda: ["svc.exe", "--watch", "--link-path", "x"],
                                       exe=lambda: r"C:\T\svc.exe")
        hard, warn = [], []
        monitor._inspect(helper, "svc.exe", hard, warn)
        self.assertEqual(hard, [("PROHIBITED PROCESS", "Bad launcher helper: svc.exe")])
        game = types.SimpleNamespace(cmdline=lambda: ["game.exe", "-badoption"], exe=lambda: r"C:\G\game.exe")
        hard, warn = [], []
        with patch.dict(scanner_ns, {"exe_version_strings": lambda p: [], "sha256_file": lambda *a, **k: None}):
            monitor._inspect(game, "game.exe", hard, warn)
        self.assertEqual(hard, [])
        self.assertEqual(warn[0][0], "GAME LAUNCH OPTIONS")

    def test_preflight(self):
        procs = [types.SimpleNamespace(info={"name": "svc.exe", "exe": r"C:\T\svc.exe",
                                             "cmdline": ["svc.exe", "--watch", "--link-path", "x"]})]
        art = [{"level": "cache", "packages": [r"C:\L\BadCache\Deep\Shader_1\x.pak"], "label": "Bad launcher cache"}]
        with patch.dict(scanner_ns, {"psutil": types.SimpleNamespace(process_iter=lambda attrs: procs),
                                     "loaded_driver_names": lambda: [], "running_cheat_mutexes": lambda: ["Bad launcher"],
                                     "cheat_artifacts": lambda **k: art, "PROCESS_ALLOWLIST": set()}):
            found = scanner.find_running_cheat_tools()
        self.assertEqual(len(found), 3)
        self.assertTrue(any("Bad launcher (running)" == f for f in found))
        self.assertTrue(any("cheat pak is ready to load" in f for f in found))
        self.assertTrue(any("Bad launcher helper (svc.exe)" == f for f in found))

    def test_cheat_file_names_and_prefetch(self):
        self.assertTrue(scanner.is_cheat_tool_file(r"C:\Users\a\Downloads\BadLauncher.exe"))
        self.assertTrue(scanner.is_cheat_tool_file("BADLAUNCHER.EXE-1A2B3C4D.pf"))
        self.assertFalse(scanner.is_cheat_tool_file("GOODLAUNCHER.EXE-1A2B3C4D.pf"))


VDF = r'''"UserLocalConfigStore"
{
    // comment
    "Software"
    {
        "Valve"
        {
            "Steam"
            {
                "apps"
                {
                    "1607250"
                    {
                        "LastPlayed"        "1795914126"
                        "LaunchOptions"     "-badoption -windowed"
                    }
                    "730"
                    {
                        "LaunchOptions"     "-novid \"quoted\""
                    }
                }
            }
        }
    }
}
'''


class SteamTests(Base):
    def test_vdf(self):
        data = scanner.parse_vdf(VDF)
        apps = data["userlocalconfigstore"]["software"]["valve"]["steam"]["apps"]
        self.assertEqual(apps["1607250"]["launchoptions"], "-badoption -windowed")
        self.assertEqual(apps["730"]["launchoptions"], '-novid "quoted"')
        self.assertEqual(scanner.parse_vdf(""), {})
        self.assertEqual(scanner.parse_vdf('"a" { "b" "c" '), {"a": {"b": "c"}})       # cut-off file

    def test_launch_options_for_every_account(self):
        self.write("Steam/userdata/111/config/localconfig.vdf", VDF.encode())
        self.write("Steam/userdata/222/config/localconfig.vdf", VDF.replace("-badoption ", "").encode())
        (self.tmp / "Steam" / "userdata" / "333").mkdir()
        entries = scanner.steam_launch_options(str(self.tmp / "Steam"))
        self.assertEqual(sorted(o for _, o in entries), ["-badoption -windowed", "-windowed"])
        f = scanner.launch_option_findings(entries)
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0][:2], ("REVIEW", "STEAM LAUNCH"))
        self.assertIn("-badoption", f[0][2])
        self.assertEqual(scanner.steam_launch_options(str(self.tmp / "nope")), [])
        # the same setting on several accounts is one finding, not one per account
        many = [(f"acc{i}/localconfig.vdf", "-badoption -windowed") for i in range(6)]
        f = scanner.launch_option_findings(many)
        self.assertEqual(len(f), 1)
        self.assertIn("6 Steam accounts", f[0][2])


class DnsTests(Base):
    def test_domains(self):
        names = {"discord.com", "bad-launcher.example", "api.bad-launcher.example", "notbad-launcher.example"}
        hits = scanner.cheat_domains_in(names)
        self.assertEqual(list(hits), ["Bad launcher server"])
        self.assertEqual(scanner.cheat_domains_in({"notbad-launcher.example"}), {})
        f = scanner.dns_findings(names)
        self.assertEqual(f[0][:2], ("REVIEW", "DNS CACHE"))

    def test_reading_the_cache_never_raises(self):
        self.assertIsInstance(scanner.dns_cache_names(), set)


class RatingTests(Base):
    def test_scores(self):
        r = scanner.rate_finding
        self.assertEqual(r("REVIEW", "CHEAT LAUNCHER", "Bad launcher data on this PC: x"), ("suspicious", 85))
        self.assertEqual(r("REVIEW", "PAK FOLDER", r"C:\G\Engine\Content\Paks is a link to C:\H"), ("suspicious", 85))
        self.assertEqual(r("REVIEW", "DNS CACHE", "this PC contacted X recently"), ("suspicious", 75))
        self.assertEqual(r("REVIEW", "STEAM LAUNCH", "MHUR starts with -x"), ("suspicious", 65))
        self.assertEqual(r("VIOLATION", "CHEAT LAUNCHER", "x\n    -> y"), ("problem", 100))


if __name__ == "__main__":
    unittest.main()
