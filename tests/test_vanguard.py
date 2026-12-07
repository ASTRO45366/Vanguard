"""Pure scanner regressions and Flask/auth integration; no game, GUI or raw disks needed."""
import ast
import bisect
from concurrent.futures import ThreadPoolExecutor
import copy
import hashlib
import hmac
import importlib.util
import io
import json
import os
from pathlib import Path
import secrets
import struct
import sys
import threading
import time
import types
import unittest
from unittest.mock import patch
from rules_guard import full_rules_only

ROOT = Path(__file__).resolve().parents[1]
TEST_SECRET = b"test-only-release-key-never-use-live-000000"
# Test values never change a caller's configured deployment environment. The abuse limits are
# off here (every test client shares one address); test_abuse_limits.py switches them on.
ABUSE_LIMITS_OFF = {"VANGUARD_LOBBY_MAX_HOURS": "0", "VANGUARD_SOLO_IDLE_MINUTES": "0",
                    "VANGUARD_PLAYERS_PER_ADDRESS": "0", "VANGUARD_LOBBY_CREATES_PER_HOUR": "0",
                    "VANGUARD_JOINS_PER_5_MIN": "0", "VANGUARD_FAILED_JOINS_PER_10_MIN": "0"}
with patch.dict(os.environ, {"VANGUARD_BUILD_SECRET": TEST_SECRET.decode(), **ABUSE_LIMITS_OFF}):
    spec = importlib.util.spec_from_file_location("vanguard_test_server", ROOT / "server.py")
    server = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(server)


def load_scanner():
    # Execute actual function/class bodies, stubbing only unavailable GUI/OS modules.
    tree = ast.parse((ROOT / "MHUR_Scanner.py").read_text(encoding="utf-8"))
    tree.body = [n for n in tree.body if not (
        isinstance(n, ast.Import) and any(a.name in ("customtkinter", "psutil", "winreg") for a in n.names)
        or isinstance(n, ast.If) and isinstance(n.test, ast.Compare)
    )]
    ns = {"__name__": "scanner_test", "__file__": str(ROOT / "MHUR_Scanner.py"),
          "ctk": types.SimpleNamespace(CTk=object, set_appearance_mode=lambda value: None),
          "winreg": types.SimpleNamespace(), "psutil": types.SimpleNamespace()}
    with patch.dict(os.environ, {"VANGUARD_BUILD_SECRET": TEST_SECRET.decode()}):
        exec(compile(tree, str(ROOT / "MHUR_Scanner.py"), "exec"), ns)
    return types.SimpleNamespace(**ns), ns


scanner, scanner_ns = load_scanner()


def fstr(text):
    data = text.encode() + b"\0"
    return struct.pack("<i", len(data)) + data


def pak(paths, version=3, payload=b"cosmetic-data", encrypted=False):
    mount = fstr("../../../HerovsGame/Content/")
    if version == 3:
        index = mount + struct.pack("<i", len(paths))
        for path in paths:
            index += fstr(path) + struct.pack("<QQQI", 0, len(payload), len(payload), 0) + b"\0" * 25
        body = payload + index
        offset = len(payload)
    else:
        # v11 primary index points to an external full directory index.
        dirs = {}
        for path in paths:
            directory, _, name = path.rpartition("/")
            dirs.setdefault(directory + "/", []).append(name)
        fdi = struct.pack("<i", len(dirs))
        for directory, files in dirs.items():
            fdi += fstr(directory) + struct.pack("<i", len(files))
            for name in files:
                fdi += fstr(name) + struct.pack("<i", 0)
        offset = len(payload) + len(fdi)
        index = mount + struct.pack("<iQIIQQ", len(paths), 0, 0, 1, len(payload), len(fdi)) + b"\0" * 20
        body = payload + fdi + index
    footer = (bytes([encrypted]) if version >= 4 else b"")
    return body + footer + scanner.PAK_MAGIC + struct.pack("<IQQ", version, offset, len(index)) + b"\0" * 20


class PakTests(unittest.TestCase):
    def analyze(self, blob, name="test.pak"):
        return scanner.analyze_stream(io.BytesIO(blob), len(blob), name, scanner.PROFILE_MODS)


    def test_unverifiable_is_blocked(self):
        self.assertEqual(self.analyze(b"no footer")["verdict"], "VIOLATION")
        self.assertEqual(self.analyze(pak(["GUI/test.uasset"], 11, encrypted=True))["verdict"], "VIOLATION")


class MftTests(unittest.TestCase):
    def test_fixups_and_torn_record(self):
        rec = bytearray(1024)
        rec[:4] = b"FILE"
        struct.pack_into("<HH", rec, 4, 48, 3)
        rec[48:54] = b"XYabcd"
        rec[510:512] = rec[1022:1024] = b"XY"
        fixed = scanner.apply_fixups(rec)
        self.assertEqual(fixed[510:512], b"ab")
        self.assertEqual(fixed[1022:1024], b"cd")
        rec[510] = 0
        self.assertIsNone(scanner.apply_fixups(rec))

    def test_sparse_signed_runlist_and_reader(self):
        runs = scanner.parse_runlist(b"\x11\x02\x05\x01\x01\x11\x01\xfe\0")
        self.assertEqual(runs, [(5, 2), (None, 1), (3, 1)])
        volume = types.SimpleNamespace(read_at=lambda off, size: bytes(range(64))[off:off + size])
        reader = scanner.RunReader(volume, runs, 4, 16)
        self.assertEqual(reader.read(), bytes(range(20, 28)) + b"\0" * 4 + bytes(range(12, 16)))
        reader.seek(-4, 2)
        self.assertEqual(reader.read(4), bytes(range(12, 16)))

    def test_synthetic_deleted_record(self):
        rec = bytearray(1024)
        rec[:4] = b"FILE"
        struct.pack_into("<HHI", rec, 0x14, 56, 0, 1024)
        name = "deleted.pak".encode("utf-16le")
        value = bytearray(66) + name
        struct.pack_into("<Q", value, 0, 5)
        value[64:66] = bytes([len(name) // 2, 1])
        alen = 24 + len(value)
        struct.pack_into("<II", rec, 56, 0x30, alen)
        struct.pack_into("<IH", rec, 56 + 16, len(value), 24)
        rec[80:80 + len(value)] = value
        struct.pack_into("<I", rec, 56 + alen, 0xffffffff)
        parsed = scanner.parse_mft_record(rec)
        self.assertEqual(parsed["name"], "deleted.pak")
        self.assertFalse(parsed["in_use"])
        self.assertEqual(parsed["parent"], 5)


class AuthTests(unittest.TestCase):
    def setUp(self):
        with server.lobbies_lock:
            server.lobbies.clear()
            server.auth = server.VanguardAuth(TEST_SECRET)
        self.lob = server.new_lobby("Test lobby")
        self.client = server.app.test_client()
        # These tests identify players by address. On a real Windows PC the scanner also sends the
        # machine's device ID (then the same PC may rejoin from anywhere), so switch it off here;
        # device-based identity has its own tests in test_identity.py.
        no_device = patch.dict(scanner_ns, {"device_id": lambda: ""})
        no_device.start()
        self.addCleanup(no_device.stop)
        self.channel = scanner.SecureChannel()
        self.requests = []

        def post(url, body, timeout=4):
            self.requests.append(copy.deepcopy(body))
            response = self.client.post("/api/session" if url.endswith("/session") else "/api/ping", json=body)
            if response.status_code != 200:
                import urllib.error
                raise urllib.error.HTTPError(url, response.status_code, str(response.get_json()), {}, None)
            return response.get_json()

        self.channel._post = post
        self.channel.open("Player", self.lob["join_code"])

    def payload(self, chal, **changes):
        p = dict(name="Player", state="ACTIVE", status="GUARD ACTIVE (CLEAR)", timer="00:01:00",
                 cycles=self.channel.seq + 1, age_ms=100, gap_ms=0, manifest="a" * 64, sd="scan",
                 proof=self.channel.proof(chal, self.channel.seq + 1, "a" * 64, "scan"), flags=[])
        p.update(changes)
        return p

    def signed(self, **changes):
        p = self.payload(self.channel.chal)
        p.update(sid=self.channel.sid, seq=self.channel.seq + 1, chal=self.channel.chal,
                 cn=secrets.token_hex(8), ts=int(time.time()))
        p.update(changes)
        p["mac"] = hmac.new(self.channel.key, server._canon(p), hashlib.sha256).hexdigest()
        return p

    def test_handshake_and_valid_guard(self):
        self.assertTrue(self.channel.send(self.payload)["trusted"])
        self.assertEqual(len(self.lob["players"]), 1)

    def test_lost_reply_retries_exact_request_without_refresh(self):
        transport = self.channel._post
        def lose_reply(url, body):
            transport(url, body)
            raise TimeoutError("simulated lost response")
        self.channel._post = lose_reply
        with self.assertRaises(TimeoutError):
            self.channel.send(self.payload)
        ip = next(iter(self.lob["players"]))
        self.lob["players"][ip]["last_seen"] = 100
        self.channel._post = transport
        self.channel.send(lambda chal: self.fail("retry must not rebuild payload"))
        self.assertEqual(self.requests[-1], self.requests[-2])
        self.assertEqual(self.lob["players"][ip]["last_seen"], 100)
        self.assertEqual(self.channel.seq, 1)

    def test_modified_retry_rejected(self):
        body = self.signed()
        self.assertEqual(server.auth.heartbeat(body)[0], 200)
        body["cycles"] += 1
        body.pop("mac")
        body["mac"] = hmac.new(self.channel.key, server._canon(body), hashlib.sha256).hexdigest()
        self.assertEqual(server.auth.heartbeat(body)[0], 409)

    def test_final_report_drains_lost_active_reply_then_sends_stopped(self):
        transport = self.channel._post
        def lose_reply(url, body):
            transport(url, body)
            raise TimeoutError("lost active reply")
        self.channel._post = lose_reply
        with self.assertRaises(TimeoutError):
            self.channel.send(self.payload)
        self.channel._post = transport
        self.channel.finish(self.payload(self.channel.chal, state="STOPPED", status="GUARD STOPPED"))
        self.assertEqual(self.requests[-3], self.requests[-2])
        self.assertEqual(self.requests[-1]["state"], "STOPPED")
        self.assertEqual(next(iter(self.lob["players"].values()))["status"], "GUARD STOPPED")
        self.assertFalse(self.channel.secure)
        self.assertIsNone(self.channel.key)

    def test_final_dq_retries_lost_reply_without_losing_violation(self):
        transport = self.channel._post
        lost = []
        def lose_once(url, body):
            reply = transport(url, body)
            if not lost:
                lost.append(True)
                raise TimeoutError("lost DQ reply")
            return reply
        self.channel._post = lose_once
        self.channel.finish(self.payload(self.channel.chal, state="DQ", status="DISQUALIFIED (TEST)"))
        self.assertEqual(self.requests[-1], self.requests[-2])
        self.assertEqual(len(self.lob["flagged"]), 1)
        self.assertEqual(len(next(iter(self.lob["reports"].values()))["history"]), 1)
        self.assertFalse(self.channel.secure)

    def test_final_report_failure_is_bounded_and_closes_channel(self):
        attempts = []
        def fail(url, body):
            attempts.append(body)
            raise TimeoutError("network unavailable")
        self.channel._post = fail
        with self.assertRaises(TimeoutError):
            self.channel.finish(dict(name="Player", state="STOPPED", status="GUARD STOPPED", flags=[]))
        self.assertEqual(len(attempts), 4)
        self.assertTrue(all(body == attempts[0] for body in attempts))
        self.assertFalse(self.channel.secure)
        with self.assertRaisesRegex(ValueError, "closed"):
            self.channel.send(self.payload)

    def test_unacknowledged_dq_survives_for_later_heartbeat_retry(self):
        transport = self.channel._post
        def fail(url, body):
            raise TimeoutError("temporary outage")
        payload = self.payload(self.channel.chal, state="DQ", status="DISQUALIFIED (TEST)")
        self.channel._post = fail
        with self.assertRaises(TimeoutError):
            self.channel.finish(payload)
        self.assertTrue(self.channel.secure)
        self.assertIsNotNone(self.channel.pending)
        self.channel._post = transport
        self.channel.finish(payload)
        self.assertEqual(len(self.lob["flagged"]), 1)
        self.assertFalse(self.channel.secure)

    def test_bad_mac_wrong_name_and_liveness(self):
        body = self.signed()
        body["mac"] = "0" * 64
        self.assertEqual(server.auth.heartbeat(body)[0], 403)
        self.assertEqual(server.auth.heartbeat(self.signed(name="Other"))[0], 403)
        reply = self.channel.send(lambda chal: self.payload(chal, proof=""))
        self.assertFalse(reply["trusted"])
        self.assertIn("no_liveness_proof", reply["flags"])

    def test_clock_flag_survives_and_manifest_changes(self):
        reply = self.client.post("/api/ping", json=self.signed(ts=int(time.time()) - 100)).get_json()
        self.assertIn("clock_skew", reply["flags"])
        self.channel.seq, self.channel.chal = 1, reply["chal"]
        reply = self.channel.send(lambda chal: self.payload(chal, manifest="b" * 64))
        self.assertIn("manifest_changed", reply["flags"])

    def test_inactive_client_cannot_claim_guard(self):
        reply = self.channel.send(lambda chal: self.payload(chal, state="IDLE"))
        self.assertFalse(reply["trusted"])
        self.assertIn("UNVERIFIED", next(iter(self.lob["players"].values()))["status"])
        duplicate = self.client.post("/api/ping", json=self.requests[-1]).get_json()
        self.assertEqual(duplicate, reply)

    def test_full_lobby_does_not_consume_sequence(self):
        self.lob["players"]["198.51.100.2"] = {"last_seen": time.time()}
        body = self.signed()
        with patch.object(server, "MAX_LOBBY_PLAYERS", 1):
            self.assertEqual(self.client.post("/api/ping", json=body).status_code, 403)
            self.assertEqual(server.auth.sessions[self.channel.sid].seq, 0)
            self.lob["players"].clear()
            self.assertEqual(self.client.post("/api/ping", json=body).status_code, 200)

    def test_exact_duplicate_survives_later_capacity_change(self):
        body = self.signed(state="DQ", status="DISQUALIFIED (TEST)")
        first = self.client.post("/api/ping", json=body).get_json()
        ip = next(iter(self.lob["flagged"]))
        self.client.post(f"/lobby/{self.lob['id']}/unban", json={"pid": server.pid_of(ip)})
        self.lob["players"]["198.51.100.2"] = {"last_seen": time.time()}
        with patch.object(server, "MAX_LOBBY_PLAYERS", 1):
            reply = self.client.post("/api/ping", json=body)
            self.assertEqual(reply.status_code, 200)
            self.assertEqual(reply.get_json(), first)
        self.assertFalse(self.lob["flagged"])

    def test_lost_contact_frees_a_slot_but_cannot_rejoin_a_now_full_lobby(self):
        self.channel.send(self.payload)
        player = next(iter(self.lob["players"].values()))
        player["last_seen"] -= server.HB_DEADLINE + 1
        url = "/lobby/" + self.lob["id"]
        substitute = scanner.SecureChannel()

        def post(api_url, body, timeout=4):
            route = "/api/session" if api_url.endswith("/session") else "/api/ping"
            response = self.client.post(route, json=body, environ_overrides={"REMOTE_ADDR": "198.51.100.2"})
            self.assertEqual(response.status_code, 200)
            return response.get_json()

        substitute._post = post
        with patch.object(server, "MAX_LOBBY_PLAYERS", 1):
            page = self.client.get(url).get_data(as_text=True)
            self.assertIn("0 of 1 players connected", page)
            self.assertIn("Lost contact", page)
            with patch.dict(scanner_ns, {"device_id": lambda: "b" * 32}):
                substitute.open("Substitute", self.lob["join_code"])
            substitute.send(lambda chal: dict(self.payload(chal), name="Substitute", state="IDLE", status="IDLE"))
            self.assertIn("1 of 1 players connected", self.client.get(url).get_data(as_text=True))
            self.assertEqual(self.client.post("/api/ping", json=self.signed()).status_code, 403)
            self.assertTrue(substitute.secure)

    def test_malformed_requests_and_size_limit(self):
        for route in ("/api/session", "/api/ping"):
            for body in ([], [1], "text", None, {"code": []}, {"sid": {}}):
                with self.subTest(route=route, body=body):
                    response = self.client.post(route, data=json.dumps(body), content_type="application/json")
                    self.assertIn(response.status_code, (400, 403))
        for key, value in (("cycles", {}), ("flags", [[]]), ("ts", "wrong"), ("scan", {"files": [None]})):
            self.assertEqual(self.client.post("/api/ping", json=self.signed(**{key: value})).status_code, 400)
        response = self.client.post("/api/ping", data=b"x" * (1024 * 1024 + 1), content_type="application/json")
        self.assertEqual(response.status_code, 413)

    def test_lobby_isolation_privacy_and_stale_details(self):
        self.channel.send(self.payload)
        ip = next(iter(self.lob["players"]))
        pid = server.pid_of(ip)
        other = server.new_lobby("Other")
        self.assertEqual(self.client.get(f"/lobby/{other['id']}/player/{pid}").status_code, 404)
        response = self.client.get(f"/lobby/{self.lob['id']}")
        self.assertNotIn(ip.encode(), response.data)
        self.assertEqual(response.headers["Referrer-Policy"], "no-referrer")
        self.assertIn(b"TRUSTED", self.client.get(f"/lobby/{self.lob['id']}/player/{pid}").data)
        self.lob["players"][ip]["last_seen"] = time.time() - 20
        self.assertIn(b"UNVERIFIED", self.client.get(f"/lobby/{self.lob['id']}/player/{pid}").data)

    def test_duplicate_dq_does_not_restore_revoked_ban(self):
        body = self.signed(state="DQ", status="DISQUALIFIED (TEST)")
        self.assertEqual(self.client.post("/api/ping", json=body).status_code, 200)
        ip = next(iter(self.lob["flagged"]))
        self.client.post(f"/lobby/{self.lob['id']}/unban", json={"pid": server.pid_of(ip)})
        self.client.post("/api/ping", json=body)
        self.assertFalse(self.lob["flagged"])

    def test_sessions_removed_on_close_and_bounded_reconnects(self):
        for _ in range(20):
            self.channel.open("Player", self.lob["join_code"])
        self.assertEqual(len(server.auth.sessions), 1)
        server.close_lobby(self.lob["id"])
        self.assertFalse(server.auth.sessions)
        self.assertFalse(server.auth.by_name)

    def test_expired_sessions_and_abandoned_lobbies_are_reaped(self):
        server.auth.sessions[self.channel.sid].last_seen = time.time() - server.SESSION_TTL - 1
        self.channel.open("New player", self.lob["join_code"])
        self.assertEqual(len(server.auth.sessions), 1)
        self.lob["players"]["198.51.100.1"] = {"last_seen": 0}
        self.lob["host_seen"] -= server.HOST_IDLE_SECONDS
        self.client.get("/")
        self.assertNotIn(self.lob["id"], server.lobbies)
        self.assertFalse(server.auth.sessions)

    def test_player_heartbeats_do_not_keep_an_abandoned_lobby_open(self):
        host_seen = self.lob["host_seen"]
        with patch.object(server.time, "monotonic", return_value=host_seen + 299):
            self.assertEqual(self.client.post("/api/ping", json=self.signed()).status_code, 200)
        self.assertEqual(self.lob["host_seen"], host_seen)
        with patch.object(server.time, "monotonic", return_value=host_seen + 300):
            self.assertNotEqual(self.client.post("/api/ping", json=self.signed()).status_code, 200)
        self.assertNotIn(self.lob["id"], server.lobbies)
        self.assertFalse(server.auth.sessions)

    def test_player_activity_resets_empty_lobby_timer(self):
        started = self.lob["activity_seen"]
        url = "/lobby/" + self.lob["id"]
        for elapsed in (240, 480, 720, 960):
            with patch.object(server.time, "monotonic", return_value=started + elapsed):
                self.assertEqual(self.client.post(url + "/presence").status_code, 204)
        with patch.object(server.time, "monotonic", return_value=started + 1199):
            self.assertEqual(self.client.post("/api/ping", json=self.signed()).status_code, 200)
            self.assertEqual(self.client.post(url + "/presence").status_code, 204)
        self.assertEqual(self.lob["activity_seen"], started + 1199)
        for player in self.lob["players"].values():
            player["last_seen"] = time.time() - 61
        with patch.object(server.time, "monotonic", return_value=started + 1260):
            self.assertEqual(self.client.get(url).status_code, 200)
        # A player who went quiet mid-Live Guard stays listed as "Lost contact" for the host,
        # but no longer counts as a live player.
        self.assertEqual(server._live_count(self.lob), 0)
        self.assertEqual({p["status"] for p in server._lobby_display_rows(self.lob).values()}, {"LOST CONTACT"})

    def test_record_cap_and_sanitized_scan(self):
        scan = {"at": "now", "folder": "mods", "files": [{"file": "x" * 1000, "size": 10,
                "verdict": "CLEAN", "note": "n" * 1000, "reasons": [["r" * 1000, "d" * 1000]],
                "unused": "never retain this"}]}
        self.channel.send(lambda chal: self.payload(chal, scan=scan))
        stored = next(iter(self.lob["reports"].values()))["scan"]["files"][0]
        self.assertEqual(len(stored["file"]), 120)
        self.assertEqual(len(stored["note"]), 200)
        self.assertNotIn("unused", stored)
        with patch.object(server, "MAX_LOBBY_RECORDS", 1):
            with server.app.test_client() as other:
                body = copy.deepcopy(self.requests[0])
                self.assertEqual(other.post("/api/session", json=body,
                                           environ_base={"REMOTE_ADDR": "198.51.100.20"}).status_code, 403)

    def test_lobby_full_allows_existing_player_to_reconnect(self):
        self.channel.send(self.payload)
        with patch.object(server, "MAX_LOBBY_PLAYERS", 1):
            self.channel.open("Player", self.lob["join_code"])
            body = copy.deepcopy(self.requests[0])
            self.assertEqual(self.client.post("/api/session", json=body,
                                              environ_base={"REMOTE_ADDR": "198.51.100.20"}).status_code, 403)

    def test_proxy_header_requires_opt_in_and_local_peer(self):
        for trusted, peer, expected in ((False, "127.0.0.1", "127.0.0.1"),
                                         (True, "203.0.113.5", "203.0.113.5"),
                                         (True, "127.0.0.1", "198.51.100.5")):
            with patch.object(server, "TRUST_CLOUDFLARE", trusted), server.app.test_request_context(
                    "/", headers={"CF-Connecting-IP": "198.51.100.5"}, environ_base={"REMOTE_ADDR": peer}):
                self.assertEqual(server.get_client_ip(), expected)

    def test_concurrent_retries_only_apply_once(self):
        body = self.signed()
        def send(_):
            with server.app.test_client() as client:
                return client.post("/api/ping", json=body).status_code
        with ThreadPoolExecutor(max_workers=4) as pool:
            self.assertEqual(list(pool.map(send, range(12))), [200] * 12)
        self.assertEqual(len(next(iter(self.lob["reports"].values()))["history"]), 1)


class ClientTests(unittest.TestCase):
    def test_fingerprint_covers_process_helpers(self):
        before = scanner.code_fingerprint()
        for method in ("_inspect", "_sha", "_in_dirs", "scan_windows"):
            with patch.object(scanner.ProcessMonitor, method, lambda *args: None):
                self.assertNotEqual(scanner.code_fingerprint(), before)

    def test_no_unsigned_fallback(self):
        self.assertNotIn("ALLOW_LEGACY_SERVER", scanner_ns)
        with patch.dict(scanner.SecureChannel.open.__globals__, {"BUILD_SECRET": b""}):
            with self.assertRaises(ValueError):
                scanner.SecureChannel().open("Player", "ABC123")

    def test_unreadable_package_marks_scan_incomplete(self):
        with __import__("tempfile").TemporaryDirectory() as tmp:
            pakpath = Path(tmp) / "unreadable.pak"
            pakpath.write_bytes(b"test")
            gui = object.__new__(scanner.ModernAntiCheat)
            gui.rt = scanner.RuntimeState()
            gui.scan_cancel = threading.Event()
            gui.log = lambda message: None
            gui.set_progress = lambda *args: None
            result = {str(pakpath): {"verdict": "ERROR", "note": "permission denied", "reasons": [], "size": 4}}
            with patch.dict(scanner.ModernAntiCheat.perform_deep_scan.__globals__, {"run_scan_pool": lambda *args: result}):
                gui.perform_deep_scan(tmp)
            self.assertTrue(gui._scan_unverified)

    def test_game_restart_reinspects_modules(self):
        fake = types.SimpleNamespace(info={"pid": 2, "name": "mhur.exe", "create_time": 123}, exe=lambda: "game.exe")
        api = types.SimpleNamespace(process_iter=lambda attrs: [fake], NoSuchProcess=RuntimeError, AccessDenied=PermissionError)
        monitor = scanner.ProcessMonitor([], "")
        monitor.game_pid = 1
        monitor.mod_seen.add("previous.dll")
        with patch.dict(scanner.ProcessMonitor.scan_processes.__globals__, {"psutil": api}):
            with patch.object(monitor, "_inspect", lambda *args: None):
                monitor.scan_processes()
        self.assertFalse(monitor.mod_seen)


class ResourcePathTests(unittest.TestCase):
    """The window/taskbar icon must be found when bundled by PyInstaller or Nuitka, not only in dev."""

    def test_finds_file_next_to_the_module(self):
        # shield.ico ships next to MHUR_Scanner.py; resource_path must locate it with no _MEIPASS.
        import os
        had = hasattr(scanner.sys, "_MEIPASS")
        saved = getattr(scanner.sys, "_MEIPASS", None)
        if had:
            del scanner.sys._MEIPASS
        try:
            got = scanner.resource_path("shield.ico")
            self.assertTrue(os.path.isabs(got))
            self.assertTrue(os.path.exists(got), got)
        finally:
            if had:
                scanner.sys._MEIPASS = saved

    def test_prefers_meipass_when_present(self):
        import os
        import tempfile
        with tempfile.TemporaryDirectory() as d:
            open(os.path.join(d, "shield.ico"), "w").close()
            scanner.sys._MEIPASS = d
            try:
                self.assertEqual(scanner.resource_path("shield.ico"), os.path.join(d, "shield.ico"))
            finally:
                del scanner.sys._MEIPASS

    def test_missing_file_returns_a_path_without_crashing(self):
        had = hasattr(scanner.sys, "_MEIPASS")
        if had:
            saved = scanner.sys._MEIPASS
            del scanner.sys._MEIPASS
        try:
            self.assertTrue(scanner.resource_path("does_not_exist_12345.ico"))
        finally:
            if had:
                scanner.sys._MEIPASS = saved


if __name__ == "__main__":
    unittest.main()
