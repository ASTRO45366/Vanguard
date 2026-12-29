"""The sealed release secret in builds, and release-secret rotation on the VM."""
import ast
import base64
import importlib.util
from pathlib import Path
import secrets
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


build = load("vanguard_build_client", ROOT / "build_client.py")
rotate = load("vanguard_rotate_secret", ROOT / "deploy" / "rotate_secret.py")


class SealTests(unittest.TestCase):
    def test_round_trip_and_nothing_readable(self):
        for _ in range(25):
            secret = secrets.token_urlsafe(48).encode()
            source = build.make_seal(secret)
            ns = {}
            exec(compile(source, "seal", "exec"), ns)
            self.assertEqual(ns["unseal"](), secret)
            blob = source.encode()
            for form in (secret, secret.hex().encode(), base64.b64encode(secret), secret[:12], secret[-12:]):
                self.assertNotIn(form, blob)

    def test_every_build_looks_different(self):
        secret = secrets.token_urlsafe(48).encode()
        self.assertNotEqual(build.make_seal(secret), build.make_seal(secret))

    def test_check_seal_rejects_a_broken_seal(self):
        secret = secrets.token_urlsafe(48).encode()
        with self.assertRaises(SystemExit):
            build.check_seal(build.make_seal(secret), secret[::-1])

    def test_scanner_source_is_patched_to_the_seal(self):
        source = (ROOT / "MHUR_Scanner.py").read_text(encoding="utf-8")
        patched = build.patch_source(source)
        ast.parse(patched)
        self.assertIn("from vanguard_seal import unseal as _unseal_build_secret\nBUILD_SECRET = _unseal_build_secret()\n", patched)
        self.assertNotIn('BUILD_SECRET = os.environ.get("VANGUARD_BUILD_SECRET"', patched)


class PackerTests(unittest.TestCase):
    """The build command (without running a compiler): Nuitka by default, secret+rules kept private."""

    def run_builder(self, packer):
        from unittest import mock
        captured = {}
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "shield.ico").write_bytes(b"icon")
            (root / "version_info.txt").write_text("filevers=(2, 0, 0, 0)", encoding="utf-8")
            tmp = root / "tmp"
            tmp.mkdir()
            client = tmp / "MHUR_Scanner.py"
            client.write_text("print(1)", encoding="utf-8")
            with mock.patch.object(build.subprocess, "run", lambda cmd, **kw: captured.update(cmd=cmd)):
                getattr(build, "build_with_" + packer)(root, tmp, client, "MHUR_Scanner")
        return captured["cmd"]

    def test_default_packer_is_nuitka(self):
        import inspect
        self.assertIn('default="nuitka"', inspect.getsource(build.main))

    def test_nuitka_command_compiles_and_keeps_rules_private(self):
        cmd = self.run_builder("nuitka")                           # the first command tried (with LTO)
        self.assertIn("nuitka", cmd)
        self.assertIn("--onefile", cmd)
        self.assertIn("--lto=yes", cmd)
        self.assertIn("--windows-console-mode=disable", cmd)       # no console window
        self.assertIn("--include-module=vanguard_rules", cmd)
        self.assertIn("--include-module=vanguard_seal", cmd)
        self.assertIn("--nofollow-import-to=vanguard_rules_example", cmd)   # placeholder never bundled
        self.assertTrue(any(a.startswith("--output-filename=MHUR_Scanner.exe") for a in cmd))
        self.assertTrue(any("2.0.0.0" in a for a in cmd))          # version carried over
        self.assertNotIn("--onefile --windowed", " ".join(cmd))    # not PyInstaller flags

    def test_nuitka_retries_without_lto(self):
        from pathlib import Path as _P
        cmds = build.nuitka_commands(_P("/root"), _P("/tmp/c.py"), "MHUR_Scanner")
        self.assertEqual(len(cmds), 2)
        for cmd in cmds:
            self.assertEqual(cmd[1:3], ["-m", "nuitka"])
        self.assertIn("--lto=yes", cmds[0])
        self.assertNotIn("--lto=yes", cmds[1])                     # fallback drops LTO, keeps the rest
        self.assertIn("--include-module=vanguard_rules", cmds[1])

    def test_tcl_and_tk_folders_are_passed_when_found(self):
        from unittest import mock
        with tempfile.TemporaryDirectory() as d:
            tcl, tk = Path(d, "tcl9.0"), Path(d, "tk9.0")
            tcl.mkdir()
            tk.mkdir()
            (tk / "tk.tcl").write_text("", encoding="utf-8")
            with mock.patch.object(build, "_tk_dirs", lambda: (tcl, tk)):
                cmd = self.run_builder("nuitka")
        self.assertIn(f"--tcl-library-dir={tcl}", cmd)
        self.assertIn(f"--tk-library-dir={tk}", cmd)

    def test_pyinstaller_fallback_still_available(self):
        cmd = self.run_builder("pyinstaller")
        self.assertIn("PyInstaller", cmd)
        self.assertIn("--exclude-module", cmd)
        self.assertIn("vanguard_rules_example", cmd)


class EnvFileTests(unittest.TestCase):
    def test_new_secret_replaces_only_its_line(self):
        with tempfile.TemporaryDirectory() as d:
            env = Path(d) / ".env"
            env.write_text("# keep\nCF_TOKEN=abc\nVANGUARD_BUILD_SECRET=old\nPORT=5000\n", encoding="utf-8")
            build.write_env_secret(env, "n" * 48)
            self.assertEqual(env.read_text(encoding="utf-8"),
                             "# keep\nCF_TOKEN=abc\nVANGUARD_BUILD_SECRET=" + "n" * 48 + "\nPORT=5000\n")
            self.assertEqual(build.read_env_secret(env), "n" * 48)

    def test_missing_env_is_created(self):
        with tempfile.TemporaryDirectory() as d:
            env = Path(d) / ".env"
            build.write_env_secret(env, "n" * 48)
            self.assertEqual(build.read_env_secret(env), "n" * 48)

    def test_secret_id_is_short_and_stable(self):
        self.assertEqual(build.secret_id("a" * 48), build.secret_id(b"a" * 48))
        self.assertEqual(len(build.secret_id("a" * 48)), 16)
        self.assertNotIn("aaaa", build.secret_id("a" * 48))


class RotateTests(unittest.TestCase):
    OLD, NEW = "o" * 48, "n" * 48
    ENV = f"VANGUARD_BUILD_SECRET={'o' * 48}\nVANGUARD_PUBLIC_URL=https://x\nPORT=5000\n"

    def test_rotation_keeps_the_previous_for_the_grace_period(self):
        text, what = rotate.rotate(self.ENV, self.NEW + "\n", 3600, now=1000)
        values = rotate.parse(text.splitlines())
        self.assertEqual(values["VANGUARD_BUILD_SECRET"], self.NEW)
        self.assertEqual(values["VANGUARD_BUILD_SECRET_PREVIOUS"], self.OLD)
        self.assertEqual(values["VANGUARD_PREVIOUS_SECRET_UNTIL"], "4600")
        self.assertEqual(values["PORT"], "5000")
        self.assertIn("keeps working", what)

    def test_revoke_drops_the_previous(self):
        text, _ = rotate.rotate(self.ENV, self.NEW, 0, now=1000)
        values = rotate.parse(text.splitlines())
        self.assertNotIn("VANGUARD_BUILD_SECRET_PREVIOUS", values)
        self.assertNotIn("VANGUARD_PREVIOUS_SECRET_UNTIL", values)

    def test_same_secret_changes_nothing(self):
        self.assertEqual(rotate.rotate(self.ENV, self.OLD, 3600), (self.ENV, "unchanged"))

    def test_only_one_previous_is_ever_kept(self):
        first, _ = rotate.rotate(self.ENV, self.NEW, 3600, now=1000)
        third, _ = rotate.rotate(first, "t" * 48, 3600, now=2000)
        values = rotate.parse(third.splitlines())
        self.assertEqual(values["VANGUARD_BUILD_SECRET_PREVIOUS"], self.NEW)
        self.assertEqual(third.count("VANGUARD_BUILD_SECRET_PREVIOUS="), 1)
        self.assertNotIn(self.OLD, third)

    def test_bad_secrets_are_refused(self):
        for bad in ("short", "x" * 31, "has space" + "x" * 40, "x" * 40 + "\nPORT=1"):
            with self.assertRaises(ValueError):
                rotate.rotate(self.ENV, bad, 3600)


if __name__ == "__main__":
    unittest.main()
