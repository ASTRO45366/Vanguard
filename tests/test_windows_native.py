"""Opt-in checks using temporary files and Windows APIs; never read a raw volume."""
import os
from pathlib import Path
import tempfile
import threading
import sys
import unittest

from test_vanguard import scanner


@unittest.skipUnless(os.name == "nt" and os.environ.get("VANGUARD_TEST_NATIVE") == "1",
                     "set VANGUARD_TEST_NATIVE=1 on Windows for native smoke tests")
class WindowsNativeTests(unittest.TestCase):
    def test_lock_blocks_writes_and_releases(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "sample.pak"
            path.write_bytes(b"temporary lock test")
            handles, failed = scanner.lock_folder_files(tmp)
            try:
                self.assertFalse(failed)
                self.assertEqual(path.read_bytes(), b"temporary lock test")
                with self.assertRaises(OSError):
                    with path.open("wb"):
                        pass
            finally:
                scanner.unlock_handles(handles)
            path.write_bytes(b"unlocked")

    def test_folder_watcher_reports_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            ready = threading.Event()
            changes = []
            def callback(action, rel):
                changes.append((action, rel))
                ready.set()
            watcher = scanner.FolderWatcher(tmp, callback)
            self.assertTrue(watcher.open())
            watcher.start()
            try:
                (Path(tmp) / "new.txt").write_text("test")
                self.assertTrue(ready.wait(3))
                self.assertTrue(any("new.txt" in rel for _, rel in changes))
            finally:
                watcher.stop()
                watcher.join(timeout=3)
            self.assertFalse(watcher.is_alive())

    def test_authenticode_signer_and_validity(self):
        # Catalog signing has no embedded signer to extract; use an embedded-signed
        # Python executable or set an explicit fixture when Python itself is unsigned.
        path = os.environ.get("VANGUARD_SIGNED_FIXTURE", sys.executable)
        self.assertTrue(scanner._authenticode_signer(path), "Choose an embedded-signed VANGUARD_SIGNED_FIXTURE")
        self.assertTrue(scanner._wintrust_verified(path))
        # A valid signature still needs a configured overlay publisher to be trusted.
        self.assertFalse(scanner.trusted_publisher(path)[0])
        with tempfile.TemporaryDirectory() as tmp:
            unsigned = Path(tmp) / "unsigned.dll"
            unsigned.write_bytes(b"MZ unsigned test")
            self.assertFalse(scanner._authenticode_signer(str(unsigned)))
            self.assertFalse(scanner._wintrust_verified(str(unsigned)))


if __name__ == "__main__":
    unittest.main()
