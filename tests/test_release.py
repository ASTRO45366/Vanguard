"""Release regressions: scan coverage, failed reads and existing cosmetic behavior."""
import io
from pathlib import Path
import tempfile
import threading
import unittest
from unittest.mock import patch

from test_vanguard import scanner, scanner_ns, pak
from rules_guard import full_rules_only
from test_deep_reports import NEW_STAGES_QUIET   # keep the real PC's folders, drivers and DNS out of it


class ReleaseScanTests(unittest.TestCase):


    def test_directory_read_error_is_reported_during_discovery(self):
        with patch.object(scanner.os, 'scandir', side_effect=PermissionError('access denied')):
            results, _, _, _, errors = scanner.discover_and_scan(['C:\\'], scanner.PROFILE_DEEP)
        self.assertFalse(results)
        self.assertEqual(len(errors), 1)
        self.assertIn('1 location(s)', errors[0])
        self.assertIn('access denied', errors[0])

    def test_file_path_cannot_be_a_verified_mod_folder(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'file.txt'
            path.write_text('not a folder')
            gui = object.__new__(scanner.ModernAntiCheat)
            gui.rt = scanner.RuntimeState()
            gui.scan_cancel = threading.Event()
            gui.log = lambda *args: None
            gui.set_progress = lambda *args: None
            clean, _ = gui.perform_deep_scan(str(path))
        self.assertTrue(clean)  # read failure alone is not a cheating accusation
        self.assertTrue(gui._scan_unverified)

    def test_mod_folder_permission_error_cannot_report_clear(self):
        gui = object.__new__(scanner.ModernAntiCheat)
        gui.rt = scanner.RuntimeState()
        gui.scan_cancel = threading.Event()
        gui.log = lambda *args: None
        gui.set_progress = lambda *args: None
        def unreadable(path, onerror):
            onerror(PermissionError('access denied'))
            return iter(())
        with patch.object(scanner.os, 'walk', unreadable):
            gui.perform_deep_scan('C:\\Mods')
        self.assertTrue(gui._scan_unverified)

    def test_deep_failures_are_orange_incomplete_findings_without_cheat_accusation(self):
        for admin, results, notes in (
                (False, {}, []),
                (True, {'locked.pak': {'verdict': 'ERROR', 'note': 'access denied'}}, []),
                (True, {}, ['$MFT is fragmented - scan is partial'])):
            gui = object.__new__(scanner.ModernAntiCheat)
            gui.scan_cancel = threading.Event()
            logs, completions = [], []
            gui.dlog = lambda message, level=None: logs.append((message, level))
            gui.set_progress = lambda *args: None
            gui.after = lambda delay, callback, *args: completions.append(args)
            with patch.dict(scanner_ns, {
                    'get_all_drives': lambda **kwargs: ['C:\\'], 'get_fs_name': lambda drive: 'NTFS',
                    'is_admin': lambda: admin,
                    'discover_and_scan': lambda *args: (results, set(), [], 0, []),
                    'collect_recycled_packages': lambda *args: [], 'run_scan_pool': lambda *args: {},
                    'scan_prefetch': lambda: ([], True), 'scan_bam': lambda: ([], True),
                    'scan_ntfs_deleted': lambda *args: {'dirs': {}, 'notes': notes, 'records': 0, 'hits': []},
                    **NEW_STAGES_QUIET}):
                gui._deep_scan_thread()
            findings = completions[0][0]
            self.assertTrue(any(severity == 'REVIEW' and source == 'SCAN INCOMPLETE'
                                for severity, source, _ in findings))
            self.assertFalse(any(severity == 'VIOLATION' for severity, _, _ in findings))

    def test_final_report_keeps_old_session_payload_when_ui_changes(self):
        gui = object.__new__(scanner.ModernAntiCheat)
        gui.chan = object()  # a newer session is already present
        gui.has_joined_session = True
        gui.finalizing = False
        gui.log = lambda *args: None
        received = []
        old_channel = type('OldChannel', (), {'finish': lambda self, payload: received.append(payload),
                                             'close': lambda self: None})()
        frozen = dict(name='Old Player', state='STOPPED', status='GUARD STOPPED')
        gui._final_ping(frozen, old_channel)
        self.assertEqual(received, [frozen])
        self.assertTrue(gui.has_joined_session)


if __name__ == '__main__':
    unittest.main()
