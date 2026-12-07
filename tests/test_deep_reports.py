from concurrent.futures import ThreadPoolExecutor
import io
import os
from pathlib import Path
import struct
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

from test_vanguard import scanner, scanner_ns, server, pak
from rules_guard import full_rules_only


class DiscoveryTests(unittest.TestCase):


    def test_cancellation_does_not_drain_entire_drive_or_deadlock(self):
        cancel = threading.Event()
        yielded = []
        def files(*args, **kwargs):
            for i in range(10000):
                if cancel.is_set():
                    return
                yielded.append(i)
                yield f'{i}.pak', f'{i}.pak', 0
        def analyze(*args):
            cancel.set()
            return {'verdict': 'CANCELLED', 'reasons': []}
        with patch.dict(scanner_ns, {'iter_files': files, 'analyze_file': analyze}):
            with ThreadPoolExecutor(max_workers=1) as pool:
                future = pool.submit(scanner.discover_and_scan, ['C:\\'], scanner.PROFILE_DEEP, cancel)
                future.result(timeout=3)
        self.assertLess(len(yielded), 100)

    def test_discovery_failures_are_reported(self):
        def fail(*args, **kwargs):
            raise OSError('simulated drive failure')
        with patch.dict(scanner_ns, {'iter_files': fail}):
            results, _, _, _, errors = scanner.discover_and_scan(['C:\\'], scanner.PROFILE_DEEP)
        self.assertFalse(results)
        self.assertIn('drive failure', errors[0])

    def test_name_only_crawl_avoids_file_stat(self):
        class Entry:
            name, path = 'test.pak', 'test.pak'
            def is_dir(self, **kwargs):
                return False
            def stat(self, **kwargs):
                raise AssertionError('file stat must not run')
        class Entries:
            def __enter__(self): return self
            def __exit__(self, *args): pass
            def __iter__(self): return self
            def __next__(self):
                if getattr(self, 'used', False): raise StopIteration
                self.used = True
                return Entry()
        with patch.object(scanner.os, 'scandir', lambda root: Entries()):
            self.assertEqual(list(scanner.iter_files('C:\\', set(), set(), names_only=True)), [('test.pak', 'test.pak', 0)])

    def test_pool_reports_completed_files_before_slow_first_file(self):
        release_slow = threading.Event()
        def analyze(path, *args):
            if path == 'slow.pak':
                self.assertTrue(release_slow.wait(2))
            return {'verdict': 'CLEAN', 'reasons': []}
        order = []
        def progress(fraction, count, total, name):
            order.append(name)
            if name == 'fast.pak': release_slow.set()
        with patch.dict(scanner_ns, {'analyze_file': analyze}):
            result = scanner.run_scan_pool(['slow.pak', 'fast.pak'], scanner.PROFILE_DEEP, on_progress=progress, workers=2)
        self.assertEqual(order[0], 'fast.pak')
        self.assertEqual(len(result), 2)


# The newer deep-scan stages, switched off for tests that are about the older ones.
NEW_STAGES_QUIET = {'evidence_folders': lambda: [], 'scan_user_folders': lambda *a, **k: ([], 0, False),
                    'read_run_history': lambda: ([], [], []), 'read_recent_files': lambda: [],
                    'driver_findings': lambda: [], 'code_integrity_flags': lambda: None,
                    'list_shadow_copies': lambda: [], 'cheat_artifacts': lambda **k: [],
                    'running_cheat_mutexes': lambda: [], 'dns_cache_names': lambda: set(),
                    'steam_launch_options': lambda: [], 'pak_mount_findings': lambda *a: ([], [], ())}


class LogTests(unittest.TestCase):
    def test_review_and_clean_have_independent_colors(self):
        self.assertEqual(scanner.log_level('[?] LIVE FILE: replay.pak'), 'REVIEW')
        self.assertEqual(scanner.LOG_COLORS['REVIEW'], '#F59E0B')
        self.assertEqual(scanner.log_level('[+] RECYCLE BIN: 80 clean packages'), 'CLEAN')
        self.assertEqual(scanner.log_level('[!] LIVE FILE: damage.pak'), 'VIOLATION')
        entries = []
        gui = object.__new__(scanner.ModernAntiCheat)
        gui.console = type('Console', (), {'insert': lambda self, index, text, tags: entries.append(tags),
                                           'see': lambda *args: None})()
        gui.after = lambda delay, callback: callback()
        gui.log('[?] Review')
        gui.log('[+] Clean')
        gui.log('[!] Violation')
        self.assertEqual(entries, [('REVIEW',), ('CLEAN',), ('VIOLATION',)])

    def test_clean_deleted_files_are_summarized_not_flagged(self):
        gui = object.__new__(scanner.ModernAntiCheat)
        gui.scan_cancel = threading.Event()
        logs, completion = [], []
        gui.dlog = lambda message, level=None: logs.append((message, level))
        gui.set_progress = lambda *args: None
        gui.after = lambda delay, callback, *args: completion.append(args)
        clean = {'verdict': 'CLEAN', 'mhur': True, 'reasons': []}
        records = [{'orig': f'C:\\HerovsGame\\Mods\\ZZZZEmote_{i}.pak', 'deleted': 'now', 'path': f'{i}.pak'}
                   for i in range(20)]
        with patch.dict(scanner_ns, {'get_all_drives': lambda **kwargs: ['C:\\'], 'get_fs_name': lambda drive: 'NTFS',
                         'is_admin': lambda: True, 'discover_and_scan': lambda *args: ({}, set(), [], 0, []),
                         'collect_recycled_packages': lambda *args: records,
                         'run_scan_pool': lambda *args: {f'{i}.pak': clean for i in range(20)},
                         'scan_prefetch': lambda: ([], True), 'scan_bam': lambda: ([], True),
                         'scan_ntfs_deleted': lambda *args: {'dirs': {}, 'notes': [], 'records': 0, 'hits': []},
                         **NEW_STAGES_QUIET}):
            gui._deep_scan_thread('/no/game/here')
        self.assertFalse(any('ZZZZEmote_' in text for text, _ in logs))     # nothing per file while scanning
        self.assertEqual(len(completion[0][0]), 20)  # full findings retained for inspection
        self.assertTrue(all(finding[0] == 'INFO' for finding in completion[0][0]))
        report = scanner.build_deep_report(completion[0][0])
        self.assertTrue(any('20 deleted, in the Recycle Bin' in text and level == 'CLEAN' for text, level in report['log']))
        self.assertFalse(any('ZZZZEmote_' in text for text, _ in report['log']))
        self.assertEqual(report['text'].count('ZZZZEmote_'), 20)               # every file is in the saved report


class ReportTests(unittest.TestCase):
    def test_report_groups_files_like_the_scanner(self):
        files = [
            {'file': 'Mods\\cheat.pak', 'verdict': 'VIOLATION', 'reasons': [['Gameplay Modification', 'db/x']], 'notes': [],
             'note': '', 'size_str': '2 KB', 'sha': 'abc', 'vlabel': 'Not allowed', 'vcss': 'bad', 'key': 'm1'},
            {'file': 'Mods\\long.pak', 'verdict': 'REVIEW', 'reasons': [['Core Gameplay Class Modification', 'host review']],
             'notes': [], 'note': '', 'size_str': '4.5 MB', 'sha': 'abc', 'vlabel': 'Review', 'vcss': 'warn', 'key': 'm2'},
            {'file': 'Mods\\skin.pak', 'verdict': 'CLEAN', 'reasons': [], 'notes': [['Hitbox Shape Changed', 'not bigger']],
             'note': '', 'size_str': '1 MB', 'sha': 'abc', 'vlabel': 'Note', 'vcss': 'low', 'key': 'm3'},
            {'file': 'Mods\\plain.pak', 'verdict': 'CLEAN', 'reasons': [], 'notes': [], 'note': '', 'size_str': '1 MB',
             'sha': 'abc', 'vlabel': 'Clean', 'vcss': 'ok', 'key': 'm4'},
        ]
        report = dict(name='Astro', updated=1764950400, banned=None, status='GUARD ACTIVE (CLEAR)', label='Protected', note='',
                      css='ok', timer='00:00:20', pid='abcdef', ver='2.0', trusted=True, exe='hash', viol=None, flags=[],
                      warns=['GAME LAUNCH OPTIONS: starts with -x'], n_bad=1, n_review=1, n_clean=2,
                      scan={'files': [], 'at': '13:01:24', 'at_ts': 1764950400, 'folder': 'mods'}, history=[(1764950400, ('Protected', 'ok'), 'X')],
                      files=files, buckets={'high': files[:2], 'low': files[2:3], 'safe': files[3:]}, n_low=2, gaps=[])
        with server.app.test_request_context('/'):
            html = server.render_template_string(server.DETAIL_TEMPLATE, r=report, lobby_id='fixture')
        self.assertIn('2 high priority', html)
        self.assertIn('2 low priority', html)
        self.assertIn('1 safe', html)
        self.assertIn('id="bucket-high" open', html)                 # problems open, the rest folded
        self.assertNotIn('id="bucket-safe" open', html)
        self.assertLess(html.index('cheat.pak'), html.index('bucket-low'))
        self.assertLess(html.index('bucket-low'), html.index('skin.pak'))
        self.assertLess(html.index('skin.pak'), html.index('bucket-safe'))
        self.assertLess(html.index('bucket-safe'), html.index('plain.pak'))
        self.assertIn('class="reason amber"', html)
        self.assertIn('Hitbox Shape Changed', html)
        self.assertIn('starts with -x', html)                        # scanner warnings sit in low priority
        self.assertIn('<time data-ts="1764950400">', html)           # shown in the viewer's own clock


if __name__ == '__main__':
    unittest.main()
