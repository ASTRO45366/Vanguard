"""The deep-scan report: suspicion scores, grouping by place, the short log and Save report."""
import os
import tempfile
import types
import unittest
from unittest.mock import patch

from test_vanguard import scanner, scanner_ns

RULES = {"NAME_FLAGS": ("flaggedname",), "LOADER_MARKERS": {"loaderx"}, "HIDDEN_PAK_SUFFIXES": (".hidden",)}
GAME = r"C:\Steam\steamapps\common\My Hero Ultra Rumble\HerovsGame\Content\Paks\Mods"


class Base(unittest.TestCase):
    def setUp(self):
        p = patch.dict(scanner_ns, RULES)
        p.start()
        self.addCleanup(p.stop)


class RatingTests(Base):
    def rate(self, sev, src, text):
        return scanner.rate_finding(sev, src, text)

    def test_proven_mods_are_always_problems(self):
        self.assertEqual(self.rate("VIOLATION", "ARCHIVE", "a.zip -> x.pak\n    -> Rule: y"), ("problem", 100))

    def test_location_decides_review_packages(self):
        inside = self.rate("REVIEW", "LIVE FILE", GAME + r"\x.pak" + "\n    -> Core class: host review required")
        outside = self.rate("REVIEW", "LIVE FILE", r"C:\Users\a\Downloads\x.pak" + "\n    -> Core class: host review required")
        disabled = self.rate("REVIEW", "LIVE FILE", GAME + r"\x.pak.hidden" + "\n    -> Core class: host review required")
        self.assertEqual(inside[0], "suspicious")
        self.assertEqual(outside[0], "low")
        self.assertEqual(disabled[0], "low")

    def test_unverifiable_deleted_files_are_low_unless_named_like_a_cheat(self):
        plain = self.rate("REVIEW", "DELETED FILE", r"MHUR package deleted, content could not be fully verified: C:\x\Skin_P.pak")
        named = self.rate("REVIEW", "DELETED FILE", r"MHUR package deleted, content could not be fully verified: C:\x\flaggedname_P.pak")
        self.assertEqual(plain[0], "low")
        self.assertEqual(named[0], "suspicious")

    def test_recent_files(self):
        gone = self.rate("REVIEW", "RECENT FILES", r"opened on 2026-11-01, no longer on this PC: " + GAME + r"\Recolor_P.pak")
        loader = self.rate("REVIEW", "RECENT FILES", r"opened on 2026-11-01, no longer on this PC: C:\G\Binaries\LoaderX_v4.zip")
        tool = self.rate("REVIEW", "RECENT FILES", r"cheat tool was opened on 2026-11-01: C:\T\x.exe")
        self.assertEqual(gone[0], "low")
        self.assertEqual(loader[0], "suspicious")
        self.assertEqual(tool[0], "suspicious")

    def test_run_history_gets_stronger_with_agreeing_records(self):
        one = self.rate("REVIEW", "RUN HISTORY", r"prohibited program was run on this PC: C:\t.exe [found in ShimCache]")
        two = self.rate("REVIEW", "RUN HISTORY", r"prohibited program was run on this PC: C:\t.exe [found in UserAssist, ShimCache]")
        renamed = self.rate("REVIEW", "RUN HISTORY", r"Tool under another name was run on this PC: C:\x.exe [found in MUICache]")
        self.assertEqual(one, ("low", 55))
        self.assertEqual(two, ("suspicious", 65))
        self.assertEqual(renamed, ("suspicious", 75))

    def test_strong_signals_are_suspicious(self):
        for src, text in (("CHEAT TOOL FILE", r"C:\t\tool.exe"), ("PREFETCH", "prohibited program was executed: T.EXE"),
                          ("DRIVER", "cheat driver installed as a service: X"),
                          ("DRIVER SIGNING", "Windows test-signing mode is on: ..."),
                          ("GAME FOLDER", "script mod loader files in the game folder (3)"),
                          ("ARCHIVE", r"cheat tool inside an archive: a.zip -> t.exe")):
            self.assertEqual(self.rate("REVIEW", src, text)[0], "suspicious", src)

    def test_notes_and_info(self):
        self.assertEqual(self.rate("REVIEW", "SCAN INCOMPLETE", "x")[0], "note")
        self.assertEqual(self.rate("INFO", "ARCHIVE", "MHUR package, content was scanned and is clean: a.zip -> c.pak")[0], "info")


class PlaceTests(Base):
    def test_places(self):
        self.assertEqual(scanner.finding_place("LIVE FILE", r"C:\A\B\x.pak" + "\n    -> R: y"), (r"C:\A\B", "x.pak"))
        self.assertEqual(scanner.finding_place("ARCHIVE", r"C:\A\p.zip -> mods/sub/x.pak"), (r"C:\A\p.zip", "x.pak"))
        self.assertEqual(scanner.finding_place("RECYCLE BIN", r"C:\M\x.pak  (deleted 2026-11-25 20:17:57)" + "\n    -> R: y"),
                         (r"C:\M", "x.pak"))
        self.assertEqual(scanner.finding_place("RESTORE POINT", r"~mods\x.pak (in a Windows restore point from 2026-11-01)"),
                         ("~mods", "x.pak"))


class ReportTests(Base):
    def findings(self):
        v = "\n    -> Gameplay Modification: rule"
        return ([("VIOLATION", "ARCHIVE", rf"C:\D\pack.zip -> mod{i}_P.pak{v}") for i in range(35)]
                + [("VIOLATION", "LIVE FILE", rf"C:\D\solo_P.pak{v}"),
                   ("VIOLATION", "LIVE FILE", rf"C:\D\solo_P.pak{v}"),                         # same file twice
                   ("VIOLATION", "RECYCLE BIN", rf"{GAME}\gone_P.pak  (deleted 2026-11-25){v}"),
                   ("REVIEW", "RECENT FILES", r"opened on 2026-11-01, no longer on this PC: " + GAME + r"\a_P.pak"),
                   ("REVIEW", "RECENT FILES", r"opened on 2026-11-02, no longer on this PC: " + GAME + r"\b_P.pak"),
                   ("REVIEW", "CHEAT TOOL FILE", r"C:\T\tool.exe"),
                   ("REVIEW", "SCAN INCOMPLETE", r"C:\: 5 location(s) could not be inspected; C:\x: denied; C:\y: denied"),
                   ("INFO", "RECYCLE BIN", r"MHUR package deleted, content was scanned and is clean: C:\M\skin_P.pak  (deleted now)")])

    def test_grouped_short_log(self):
        r = scanner.build_deep_report(self.findings(), {"date": "2026-11-28 00:43", "seconds": 412, "admin": True})
        self.assertEqual([len(g["mods"]) for g in r["problems"]], [35, 1, 1])
        log = "\n".join(m for m, _ in r["log"])
        self.assertIn("35 gameplay mods inside C:\\D\\pack.zip", log)
        self.assertIn("and 32 more, listed in the saved report", log)
        self.assertIn("PROBLEM: solo_P.pak in C:\\D", log)
        self.assertIn("deleted to the Recycle Bin from", log)
        self.assertIn("SUSPICIOUS (75/100) CHEAT TOOL FILE", log)
        self.assertIn("Low suspicion, not listed here: 2 recently opened file(s)", log)
        self.assertNotIn("a_P.pak", log)                                   # low items only in the saved report
        self.assertIn("SCAN INCOMPLETE: C:\\: 5 location(s) could not be inspected\n", log + "\n")
        self.assertNotIn("denied", log)
        self.assertIn("Cosmetic mods checked and clean: 1 deleted, in the Recycle Bin", log)
        levels = {lvl for _, lvl in r["log"]}
        self.assertEqual(levels, {"VIOLATION", "REVIEW", "INFO", "CLEAN"})

    def test_saved_report_has_everything(self):
        text = scanner.build_deep_report(self.findings(), {"date": "2026-11-28 00:43", "seconds": 412, "admin": True})["text"]
        self.assertIn("Result: 37 gameplay mod(s) in 3 place(s), 1 suspicious item(s), 2 low-suspicion item(s)", text)
        for i in range(35):
            self.assertIn(f"mod{i}_P.pak", text)
        self.assertIn("[35/100] RECENT FILES", text)                        # inside the game folder, still low
        self.assertIn("a_P.pak", text)
        self.assertIn("C:\\y: denied", text)
        self.assertIn("RECYCLE BIN: C:\\M\\skin_P.pak", text)
        self.assertEqual(text.count("solo_P.pak"), 1)

    def test_long_lists_are_capped_in_the_log(self):
        many = [("VIOLATION", "LIVE FILE", rf"C:\F{i}\m_P.pak" + "\n    -> R: y") for i in range(scanner.REPORT_SHOW_MAX + 7)]
        r = scanner.build_deep_report(many)
        self.assertIn("7 more place(s) with problems", r["log"][-1][0])

    def test_nothing_found(self):
        r = scanner.build_deep_report([])
        self.assertEqual((r["problems"], r["suspicious"], r["low"], r["log"]), ([], [], [], []))
        self.assertIn("(none)", r["text"])


class KnownFolderTests(unittest.TestCase):
    def test_userassist_folder_ids(self):
        with patch.dict(os.environ, {"ProgramW6432": r"D:\Programs", "SystemRoot": r"C:\Windows"}):
            self.assertEqual(scanner.resolve_known_folder(r"{6D809377-6AF0-444B-8957-A3773F02200E}\Tool\t.exe"),
                             "D:\\Programs\\Tool\\t.exe")
            self.assertEqual(scanner.resolve_known_folder(r"{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\cmd.exe"),
                             os.path.join(r"C:\Windows", "System32") + "\\cmd.exe")
        self.assertEqual(scanner.resolve_known_folder(r"{00000000-0000-0000-0000-000000000000}\x.exe"),
                         r"{00000000-0000-0000-0000-000000000000}\x.exe")
        self.assertEqual(scanner.resolve_known_folder(r"C:\x.exe"), r"C:\x.exe")
        self.assertEqual(scanner.resolve_known_folder("Microsoft.Windows.Explorer"), "Microsoft.Windows.Explorer")

    def test_same_program_merges_across_records_and_zero_counts_are_hidden(self):
        with patch.dict(scanner_ns, {"CHEAT_TOOL_FRAGMENTS": {"sometool": ("hard", "Some Tool")}, "CHEAT_TOOL_EXACT": {}}), \
                patch.dict(os.environ, {"ProgramW6432": r"C:\Program Files"}):
            out = scanner.run_history_findings(
                userassist=[(r"{6D809377-6AF0-444B-8957-A3773F02200E}\T\sometool.exe", 0, 134_000_000_000_000_000)],
                muicache=[], shimcache=[(r"C:\Program Files\T\sometool.exe", 134_000_000_000_000_000)])
        self.assertEqual(len(out), 1)
        self.assertIn(r"C:\Program Files\T\sometool.exe", out[0][2])
        self.assertIn("UserAssist, ShimCache", out[0][2])
        self.assertNotIn("0 time(s)", out[0][2])


class SaveReportTests(unittest.TestCase):
    def gui(self, report=None, console=""):
        g = object.__new__(scanner.ModernAntiCheat)
        g.deep_report = report
        g.console = types.SimpleNamespace(get=lambda a, b: console)
        g.logs = []
        g.log = lambda message, level=None: g.logs.append(message)
        return g

    def test_deep_report_first_then_activity_log(self):
        self.assertEqual(self.gui({"text": "REPORT"}).report_text(), ("deep scan", "REPORT"))
        kind, text = self.gui(None, "line one\n").report_text()
        self.assertEqual(kind, "activity log")
        self.assertTrue(text.startswith("Vanguard activity log\nSaved: "))
        self.assertTrue(text.endswith("line one"))
        self.assertEqual(self.gui(None, "  \n").report_text(), (None, ""))

    def test_save_writes_the_file(self):
        g = self.gui({"text": "REPORT\nsecond line"})
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "r.txt")
            fake = types.SimpleNamespace(asksaveasfilename=lambda **kw: path)
            with patch.dict("sys.modules", {"tkinter.filedialog": fake, "tkinter": types.SimpleNamespace(filedialog=fake)}):
                g.save_report()
            with open(path, encoding="utf-8") as f:
                self.assertEqual(f.read().splitlines(), ["REPORT", "second line"])
        self.assertTrue(g.logs[-1].startswith("[+] Report saved:"))

    def test_cancelled_dialog_and_empty_report(self):
        g = self.gui({"text": "REPORT"})
        fake = types.SimpleNamespace(asksaveasfilename=lambda **kw: "")
        with patch.dict("sys.modules", {"tkinter.filedialog": fake, "tkinter": types.SimpleNamespace(filedialog=fake)}):
            g.save_report()
        self.assertEqual(g.logs, [])
        empty = self.gui(None, "")
        empty.save_report()
        self.assertIn("Nothing to save yet", empty.logs[-1])


if __name__ == "__main__":
    unittest.main()
