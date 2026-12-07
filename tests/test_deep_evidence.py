"""The extra deep-scan evidence: renamed and zipped packages, the game folder, run history, recent
files, drivers, driver signing and restore points. Uses placeholder rules only."""
import codecs
import json
import os
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch
import zipfile

from test_vanguard import scanner, scanner_ns, pak

RULES = {
    "NAME_FLAGS": ("flaggedname",),
    "CHEAT_TOOL_FRAGMENTS": {"sometool": ("hard", "Some Tool"), "maybetool": ("review", "Maybe Tool")},
    "CHEAT_TOOL_EXACT": {},
    "CHEAT_DRIVERS": {"somedriver.sys": ("hard", "Some cheat driver")},
    "PROXY_DLL_NAMES": {"proxy.dll", "other.dll"},
    "FORBIDDEN_HOOKS": [b"HOOK-LIBRARY-MARKER"],
    "LOADER_MARKERS": {"loaderdir", "loader.dll"},
    "SCRIPT_MOD_EXTS": (".script",),
    "SUSPECT_DIR_MARKERS": (os.sep + "downloads" + os.sep,),
    "MHUR_PATH_MARKERS": ("gamemarker",),
    "OFFICIAL_GAME_PACKS": set(),
    "HIDDEN_PAK_SUFFIXES": (".hidden",),
    "TOOL_FILE_EXTS": (".exe", ".dll", ".sys", ".zip"),
    "ARCHIVE_EXTRACT_MAX": 64 * 1024 * 1024,
    "ARCHIVE_MAX_FILES": 100,
    "ARCHIVE_MAX_MEMBERS": 1000,
    "DISGUISED_MAX_FILES": 10_000,
    "SHADOW_COPIES_MAX": 4,
}


def result(verdict, mhur=True, reason=("Rule", "matched")):
    return {"verdict": verdict, "reasons": [reason] if verdict in ("VIOLATION", "REVIEW") else [],
            "sha256": None, "mhur": mhur, "note": "", "size": 0}


class Base(unittest.TestCase):
    def setUp(self):
        p = patch.dict(scanner_ns, RULES)
        p.start()
        self.addCleanup(p.stop)
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(lambda: __import__("shutil").rmtree(self.tmp, ignore_errors=True))

    def write(self, rel, data):
        path = self.tmp / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path


class SniffTests(Base):
    def test_packages_are_recognised_by_content_not_name(self):
        self.assertEqual(scanner.sniff_package(str(self.write("a.dat", pak(["x/y.uasset"])))), "pak")
        self.assertEqual(scanner.sniff_package(str(self.write("b.png", scanner.UTOC_MAGIC + b"\0" * 100))), "utoc")
        self.assertIsNone(scanner.sniff_package(str(self.write("c.txt", b"hello world " * 100))))
        self.assertIsNone(scanner.sniff_package(str(self.write("d.bin", b"x"))))
        self.assertIsNone(scanner.sniff_package(str(self.tmp / "missing")))


class UserFolderTests(Base):
    BIG = b"\0" * (70 * 1024)

    def scan(self, analyze):
        with patch.dict(scanner_ns, {"analyze_file": analyze}):
            return scanner.scan_user_folders([str(self.tmp)], scanner.PROFILE_DEEP)

    def test_renamed_package_is_judged_as_a_package(self):
        self.write("Downloads/holiday.jpg", pak(["x/y.uasset"], payload=self.BIG))
        seen = []

        def analyze(path, prof, cancel=None, on_bytes=None, as_name=None):
            seen.append(as_name)
            return result("VIOLATION")
        findings, checked, truncated = self.scan(analyze)
        self.assertEqual(seen, ["holiday.jpg.pak"])
        self.assertEqual([f[:2] for f in findings], [("VIOLATION", "RENAMED PACKAGE")])
        self.assertIn("disguised file name", findings[0][2])
        self.assertEqual((checked, truncated), (1, False))

    def test_tiny_renamed_packages_count_but_real_package_names_are_left_to_the_crawl(self):
        self.write("tiny.dat", pak(["x/y.uasset"]))                      # real cheat paks can be a few KB
        self.write("mod.pak", pak(["x/y.uasset"], payload=self.BIG))      # the drive crawl handles these
        seen = []
        findings, _, _ = self.scan(lambda path, *a, **k: seen.append(os.path.basename(path)) or result("VIOLATION"))
        self.assertEqual(seen, ["tiny.dat"])
        self.assertEqual(len(findings), 1)

    def test_zip_members_are_unpacked_safely_and_checked(self):
        archive = self.tmp / "Downloads" / "pack.zip"
        archive.parent.mkdir(parents=True)
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("mods/cheat.pak", pak(["x/y.uasset"]))
            z.writestr("../../escape/clean.pak", pak(["x/z.uasset"]))
            z.writestr("sometool.exe", b"MZ")
            z.writestr("readme.txt", b"hi")
        analyzed = []

        def analyze(path, prof, cancel=None, on_bytes=None, as_name=None):
            analyzed.append(path)
            self.assertTrue(os.path.isfile(path))
            return result("VIOLATION") if path.endswith("cheat.pak") else result("CLEAN")
        findings, _, _ = self.scan(analyze)
        tmp_root = tempfile.gettempdir()
        self.assertEqual(len(analyzed), 2)
        self.assertTrue(all(os.path.realpath(p).startswith(os.path.realpath(tmp_root)) for p in analyzed))
        self.assertFalse(any(".." in p for p in analyzed))
        self.assertFalse(any(os.path.exists(p) for p in analyzed))        # temporary copies are removed
        kinds = sorted((f[0], f[1]) for f in findings)
        self.assertEqual(kinds, [("INFO", "ARCHIVE"), ("REVIEW", "ARCHIVE"), ("VIOLATION", "ARCHIVE")])
        self.assertTrue(any("cheat tool inside an archive" in f[2] and "sometool.exe" in f[2] for f in findings))

    def test_oversized_archive_is_reported_only_for_game_packages(self):
        archive = self.tmp / "big.zip"
        with zipfile.ZipFile(archive, "w") as z:
            z.writestr("flaggedname_mod.pak", pak(["x/y.uasset"]))
            z.writestr("someothergame.pak", pak(["x/y.uasset"]))
        with patch.dict(scanner_ns, {"ARCHIVE_EXTRACT_MAX": 10}):
            findings, _, _ = self.scan(lambda *a, **k: self.fail("too large to unpack"))
        self.assertEqual(len(findings), 1)
        self.assertIn("too large to unpack", findings[0][2])
        self.assertIn("flaggedname_mod.pak", findings[0][2])

    def test_broken_archive_does_not_stop_the_scan(self):
        self.write("broken.zip", b"PK\x03\x04 not really a zip")
        self.assertEqual(scanner.scan_zip_archive(str(self.tmp / "broken.zip"), scanner.PROFILE_DEEP)["note"][:12],
                         "not readable")

    def test_file_limit_is_reported(self):
        for i in range(5):
            self.write(f"f{i}.txt", b"x")
        with patch.dict(scanner_ns, {"analyze_file": lambda *a, **k: result("CLEAN")}):
            _, checked, truncated = scanner.scan_user_folders([str(self.tmp)], scanner.PROFILE_DEEP, max_files=3)
        self.assertEqual((checked, truncated), (3, True))


class GameFolderTests(Base):
    def test_loaders_proxies_and_plugins_are_found(self):
        base = self.tmp / "Game"
        self.write("Game/Binaries/Win64/proxy.dll", b"MZ ... HOOK-LIBRARY-MARKER ...")
        self.write("Game/Binaries/Win64/other.dll", b"MZ plain")
        self.write("Game/Binaries/Win64/plugin.asi", b"MZ")
        self.write("Game/Binaries/Win64/loaderdir/settings.ini", b"")
        self.write("Game/Binaries/Win64/loaderdir/mods/a.script", b"")
        self.write("Game/Content/x.script", b"")
        self.write("Game/Binaries/Win64/game.exe", b"MZ")
        out = scanner.scan_game_folder(str(base), signed=lambda path: False)
        texts = "\n".join(f[2] for f in out)
        self.assertIn(("VIOLATION", "GAME FOLDER"), [f[:2] for f in out])
        self.assertIn("unsigned other.dll", texts)
        self.assertIn("ASI plugin", texts)
        self.assertIn("script mod loader files in the game folder (2)", texts)   # files inside the loader folder
        self.assertIn("1 script mod file(s)", texts)
        self.assertNotIn("game.exe", texts)

    def test_signed_copies_of_windows_dlls_are_fine(self):
        self.write("Game/Binaries/other.dll", b"MZ plain")
        self.assertEqual(scanner.scan_game_folder(str(self.tmp / "Game"), signed=lambda path: True), [])

    def test_missing_folder(self):
        self.assertEqual(scanner.scan_game_folder(str(self.tmp / "nope")), [])
        self.assertEqual(scanner.scan_game_folder(None), [])


def userassist_data(count, filetime):
    data = bytearray(72)
    struct.pack_into("<I", data, 4, count)
    struct.pack_into("<Q", data, 60, filetime)
    return bytes(data)


def shimcache_blob(entries):
    blob = bytearray(0x34)
    struct.pack_into("<I", blob, 0, 0x34)
    for path, ft in entries:
        raw = path.encode("utf-16le")
        body = struct.pack("<H", len(raw)) + raw + struct.pack("<Q", ft) + struct.pack("<I", 0)
        blob += b"10ts" + b"\0" * 4 + struct.pack("<I", len(body)) + body
    return bytes(blob)


FT_2026 = 134_000_000_000_000_000      # a FILETIME in 2025/2026


class RunHistoryTests(Base):
    def test_userassist_names_are_rot13(self):
        name = codecs.encode(r"C:\Tools\sometool.exe", "rot_13")
        path, count, ft = scanner.parse_userassist(name, userassist_data(7, FT_2026))
        self.assertEqual((path, count, ft), (r"C:\Tools\sometool.exe", 7, FT_2026))
        self.assertEqual(scanner.parse_userassist(name, b"")[1:], (0, 0))

    def test_muicache_keeps_the_program_description(self):
        values = [(r"C:\A\app.exe.FriendlyAppName", "Some Tool 7.5"), (r"C:\A\app.exe.ApplicationCompany", "X"),
                  (r"C:\B\old.exe", "Old style"), ("LangID", b"\x09\x04"), (5, "bad")]
        self.assertEqual(scanner.parse_muicache(values),
                         [(r"C:\A\app.exe", "Some Tool 7.5"), (r"C:\B\old.exe", "Old style")])

    def test_shimcache_entries(self):
        blob = shimcache_blob([(r"C:\X\sometool.exe", FT_2026), (r"C:\Windows\notepad.exe", 0)])
        self.assertEqual(scanner.parse_shimcache(blob), [(r"C:\X\sometool.exe", FT_2026), (r"C:\Windows\notepad.exe", 0)])
        self.assertEqual(scanner.parse_shimcache(b"short"), [])
        self.assertEqual(scanner.parse_shimcache(blob[:-6]), [(r"C:\X\sometool.exe", FT_2026)])   # cut-off entry dropped

    def test_one_finding_per_program_naming_every_record(self):
        out = scanner.run_history_findings(
            userassist=[(r"C:\T\sometool.exe", 3, FT_2026), (r"C:\T\editor.exe", 9, FT_2026)],
            muicache=[(r"C:\T\sometool.exe", "x"), (r"C:\T\renamed.exe", "Some Tool Pro")],
            shimcache=[(r"C:\T\sometool.exe", FT_2026), (r"C:\T\maybetool.exe", FT_2026)])
        self.assertEqual(len(out), 2)
        first = next(f for f in out if r"C:\T\sometool.exe" in f[2])
        self.assertIn("UserAssist, MUICache, ShimCache", first[2])
        self.assertIn("3 time(s)", first[2])
        renamed = next(f for f in out if "renamed.exe" in f[2])
        self.assertIn("Some Tool under another name", renamed[2])
        self.assertTrue(all(f[:2] == ("REVIEW", "RUN HISTORY") for f in out))   # review-only tools are not listed


def lnk(path, unicode=False, idlist=False):
    head = bytearray(0x4C)
    head[0:4] = b"\x4c\x00\x00\x00"
    struct.pack_into("<I", head, 0x14, 0x02 | (0x01 if idlist else 0))
    out = bytes(head) + ((struct.pack("<H", 4) + b"\x02\0\0\0") if idlist else b"")
    hsize = 0x24 if unicode else 0x1C
    vol = struct.pack("<I", 0x10) + b"\0" * 12
    ansi = path.encode("cp1252", "replace") + b"\0"
    base_off, suffix_off = hsize + len(vol), hsize + len(vol) + len(ansi)
    tail = vol + ansi + b"\0"
    extra = b""
    if unicode:
        ubase = hsize + len(tail)
        wide = path.encode("utf-16le") + b"\0\0"
        tail += wide + b"\0\0"
        extra = struct.pack("<II", ubase, ubase + len(wide))
    return out + struct.pack("<7I", hsize + len(tail), hsize, 1, hsize, base_off, 0, suffix_off) + extra + tail


class RecentFileTests(Base):
    def test_shortcut_targets(self):
        self.assertEqual(scanner.parse_lnk_target(lnk(r"C:\Users\a\Downloads\mod.pak")), r"C:\Users\a\Downloads\mod.pak")
        self.assertEqual(scanner.parse_lnk_target(lnk(r"D:\Spiele\テスト.pak", unicode=True, idlist=True)),
                         r"D:\Spiele\テスト.pak")
        self.assertIsNone(scanner.parse_lnk_target(b"not a shortcut"))
        self.assertIsNone(scanner.parse_lnk_target(lnk(r"C:\x.pak")[:0x50]))

    def test_only_rule_matches_are_reported(self):
        entries = [(r"C:\Users\a\Downloads\flaggedname_v2.pak", "2026-11-01 10:00:00"),   # gone + flagged
                   (r"D:\gamemarker\Paks\~mods\x.pak", "2026-11-02 10:00:00"),           # gone + game path
                   (r"C:\Users\a\Downloads\othergame.pak", "2026-11-03 10:00:00"),       # gone, not MHUR
                   (r"C:\Users\a\Downloads\still_here_flaggedname.pak", "2026-11-04"),   # still exists
                   (r"C:\Tools\sometool.exe", "2026-11-05 10:00:00"),
                   (r"C:\Users\a\Documents\essay.docx", "2026-11-06")]
        out = scanner.recent_file_findings(entries, exists=lambda p: "still_here" in p)
        texts = [f[2] for f in out]
        self.assertEqual(len(out), 3)
        self.assertTrue(any("flaggedname_v2.pak" in t and "no longer on this PC" in t for t in texts))
        self.assertTrue(any("gamemarker" in t for t in texts))
        self.assertTrue(any("cheat tool was opened" in t for t in texts))


class DriverTests(Base):
    def test_known_cheat_driver_counts_even_when_not_loaded(self):
        f = scanner.driver_service_finding("whatever", r"\??\C:\Somewhere\SomeDriver.sys", 1,
                                           signed=lambda p: True, exists=lambda p: False)
        self.assertEqual(f[:2], ("REVIEW", "DRIVER"))
        self.assertIn("Some cheat driver", f[2])

    def test_unsigned_kernel_driver_from_a_user_folder(self):
        path = os.path.join(os.sep + "users", "a", "downloads", "x.sys")
        f = scanner.driver_service_finding("x", path, 1, signed=lambda p: False, exists=lambda p: True)
        self.assertIn("unsigned kernel driver", f[2])
        self.assertIsNone(scanner.driver_service_finding("x", path, 1, signed=lambda p: True, exists=lambda p: True))
        self.assertIsNone(scanner.driver_service_finding("x", path, 1, signed=lambda p: False, exists=lambda p: False))
        self.assertIsNone(scanner.driver_service_finding("x", path, 0x10, signed=lambda p: False, exists=lambda p: True))

    def test_cheat_driver_files_count_as_tool_files(self):
        self.assertTrue(scanner.is_cheat_tool_file(r"C:\Users\a\Downloads\SomeDriver.sys"))
        self.assertFalse(scanner.is_cheat_tool_file(r"C:\Users\a\Downloads\normal.sys"))

    def test_driver_signing_flags(self):
        self.assertEqual(scanner.code_integrity_findings(None), [])
        self.assertEqual(scanner.code_integrity_findings(0x01), [])
        texts = [f[2] for f in scanner.code_integrity_findings(0x01 | scanner.CI_TESTSIGN | scanner.CI_DEBUGMODE)]
        self.assertEqual(len(texts), 2)
        self.assertIn("test-signing mode is on", texts[0])


class RestorePointTests(Base):
    def test_shadow_list_parsing(self):
        dev = "\\\\?\\GLOBALROOT\\Device\\HarddiskVolumeShadowCopy"
        text = json.dumps([{"d": dev + "1", "v": "\\\\?\\Volume{A}\\", "t": "2026-11-01 10:00:00"},
                           {"d": dev + "2", "v": "\\\\?\\Volume{A}\\", "t": "2026-11-20 10:00:00"},
                           {"d": "C:\\not-a-shadow", "v": "x", "t": "2026"}])
        out = scanner.parse_shadow_list(text)
        self.assertEqual([s["device"][-1] for s in out], ["2", "1"])             # newest first
        self.assertEqual(out[0]["volume"], "\\\\?\\volume{a}\\")
        self.assertEqual(len(scanner.parse_shadow_list(json.dumps({"d": dev + "3", "v": "v", "t": "t"}))), 1)
        self.assertEqual(scanner.parse_shadow_list("not json"), [])
        self.assertEqual(scanner.parse_shadow_list(""), [])

    def test_mods_that_are_gone_now_are_checked_once(self):
        paks = self.tmp / "now" / "Paks"
        keep = self.write("now/Paks/~mods/keep.pak", b"same")
        mirror = os.path.splitdrive(str(paks))[1].strip("\\/")   # a restore point holds the path after the drive letter
        for n in (1, 2):
            old = self.write(f"shadow{n}/{mirror}/~mods/keep.pak", b"same")
            os.utime(old, (keep.stat().st_atime, keep.stat().st_mtime))
            self.write(f"shadow{n}/{mirror}/~mods/gone.pak", b"cheat")
        shadows = [{"device": str(self.tmp / f"shadow{n}"), "volume": "vol", "when": f"2026-11-0{n}"} for n in (2, 1)]
        analyzed = []

        def analyze(path, *a, **k):
            analyzed.append(path)
            r = result("VIOLATION")
            r["sha256"] = "same-content"
            return r
        with patch.dict(scanner_ns, {"analyze_file": analyze}):
            findings, copies = scanner.scan_restore_points(str(paks), shadows, scanner.PROFILE_DEEP,
                                                           volume_of=lambda d: "vol")
        self.assertEqual(copies, 2)
        self.assertTrue(all(p.endswith("gone.pak") for p in analyzed))           # unchanged files are skipped
        self.assertEqual(len(findings), 1)                                        # same content reported once
        self.assertEqual(findings[0][:2], ("VIOLATION", "RESTORE POINT"))
        self.assertIn("restore point from 2026-11-02", findings[0][2])

    def test_other_drives_restore_points_are_ignored(self):
        shadows = [{"device": str(self.tmp), "volume": "other", "when": "x"}]
        self.assertEqual(scanner.scan_restore_points(str(self.tmp), shadows, scanner.PROFILE_DEEP,
                                                     volume_of=lambda d: "vol"), ([], 0))


class FindingTextTests(Base):
    def test_package_finding_levels(self):
        f = scanner.package_finding
        self.assertEqual(f("S", "w", result("VIOLATION"))[0], "VIOLATION")
        self.assertEqual(f("S", "w", result("REVIEW"))[0], "REVIEW")
        self.assertIn("content was scanned and is clean", f("S", "w", result("CLEAN"))[2])
        self.assertIsNone(f("S", "w", result("CLEAN", mhur=False)))
        self.assertIsNone(f("S", "w", result("SKIP", mhur=False)))
        self.assertIsNone(f("S", "w", result("ERROR", mhur=None)))
        self.assertEqual(f("S", "w", result("ERROR", mhur=None), flagged=True)[0], "REVIEW")


if __name__ == "__main__":
    unittest.main()
