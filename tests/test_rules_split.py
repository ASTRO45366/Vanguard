"""The private/public rules split and the protections around it. Uses no real rule values."""
import ast
from pathlib import Path
import types
import unittest
from unittest.mock import patch

import test_vanguard as tv

scanner, scanner_ns, server = tv.scanner, tv.scanner_ns, tv.server
ROOT = Path(__file__).resolve().parents[1]


def assigned_names(path):
    tree = ast.parse(path.read_text(encoding="utf-8"))
    return {t.id for n in tree.body if isinstance(n, ast.Assign) for t in n.targets if isinstance(t, ast.Name)}


class RulesFileTests(unittest.TestCase):
    def test_example_rules_define_every_rule(self):
        names = assigned_names(ROOT / "vanguard_rules_example.py")
        self.assertEqual([n for n in scanner.RULE_NAMES if n not in names], [])

    def test_example_rules_are_marked_as_example(self):
        tree = ast.parse((ROOT / "vanguard_rules_example.py").read_text(encoding="utf-8"))
        edition = [ast.literal_eval(n.value) for n in tree.body if isinstance(n, ast.Assign)
                   and any(isinstance(t, ast.Name) and t.id == "EDITION" for t in n.targets)]
        self.assertEqual(edition, ["example"])

    @unittest.skipUnless((ROOT / "vanguard_rules.py").is_file(), "private rules not present")
    def test_private_rules_define_every_rule(self):
        names = assigned_names(ROOT / "vanguard_rules.py")
        self.assertEqual([n for n in scanner.RULE_NAMES if n not in names], [])
        self.assertEqual(scanner.RULES_EDITION, "full")

    def test_scanner_source_holds_no_rule_values(self):
        # Every rule comes from the rules module; none may be redefined in the scanner itself.
        self.assertEqual(sorted(set(scanner.RULE_NAMES) & assigned_names(ROOT / "MHUR_Scanner.py")), [])


class FingerprintTests(unittest.TestCase):
    def test_emptying_a_rule_at_runtime_changes_the_fingerprint(self):
        before = scanner.code_fingerprint()
        with patch.dict(scanner_ns, {"CHEAT_DRIVERS": {}}):
            self.assertNotEqual(scanner.code_fingerprint(), before)
        self.assertEqual(scanner.code_fingerprint(), before)

    def test_developer_builds_show_as_not_verified(self):
        self.assertIn("placeholder_rules", server.HARD_FLAGS)
        label, note, css = server.friendly_status("UNVERIFIED (placeholder_rules)")
        self.assertEqual((label, css), ("Unverified", "warn"))
        self.assertIn("detection rules", note)


class GenuineProgramTests(unittest.TestCase):
    def test_windows_folder_counts_as_genuine(self):
        with patch.dict(scanner_ns, {"_wintrust_verified": lambda path: False}), \
                patch.dict("os.environ", {"SystemRoot": "/sysroot"}):
            self.assertTrue(scanner.genuine_program("/sysroot/explorer.exe"))
            self.assertFalse(scanner.genuine_program("/Users/me/Downloads/explorer.exe"))

    def test_elsewhere_a_valid_signature_is_required(self):
        with patch.dict("os.environ", {"SystemRoot": "/sysroot"}):
            with patch.dict(scanner_ns, {"_wintrust_verified": lambda path: True}):
                self.assertTrue(scanner.genuine_program("/apps/discord.exe"))
            with patch.dict(scanner_ns, {"_wintrust_verified": lambda path: False}):
                self.assertFalse(scanner.genuine_program("/apps/discord.exe"))
        self.assertFalse(scanner.genuine_program(""))

    def test_result_is_cached_per_file(self):
        calls = []
        monitor = scanner.ProcessMonitor([], "")
        proc = types.SimpleNamespace(exe=lambda: r"C:\Apps\overlay.exe")
        api = types.SimpleNamespace(Process=lambda pid: proc)
        with patch.dict(scanner_ns, {"psutil": api, "genuine_program": lambda p: calls.append(p) or True}):
            self.assertTrue(monitor._genuine(7))
            self.assertTrue(monitor._genuine(8))
        self.assertEqual(len(calls), 1)


if __name__ == "__main__":
    unittest.main()
