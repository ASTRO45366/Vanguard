import os
import time
import json
import hmac
import hashlib
import secrets
import re
import string
import threading
import webbrowser
import subprocess
import ipaddress
from collections import deque
import sys
import shutil
from functools import wraps


def _load_local_settings():
    """Local development only; systemd-provided environment values take precedence."""
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env")
    allowed = {"CF_TOKEN", "VANGUARD_BUILD_SECRET", "VANGUARD_PUBLIC_URL", "VANGUARD_TRUST_CLOUDFLARE",
               "VANGUARD_MAX_LOBBIES", "VANGUARD_MAX_LOBBY_PLAYERS", "PORT"}
    try:
        with open(path, encoding="utf-8-sig") as settings:
            for line in settings:
                key, separator, value = line.strip().partition("=")
                if separator and key in allowed:
                    value = value.strip()
                    if len(value) >= 2 and value[0] == value[-1] and value[0] in "\"'":
                        value = value[1:-1]
                    os.environ.setdefault(key, value)
    except FileNotFoundError:
        pass


if __name__ == "__main__" and os.name == "nt":
    def _show_startup_error(kind, value, traceback):
        sys.__excepthook__(kind, value, traceback)
        try:
            input("\nServer stopped. Press Enter to close this window...")
        except (EOFError, KeyboardInterrupt):
            pass
    sys.excepthook = _show_startup_error

_load_local_settings()

from markupsafe import Markup
from flask import Flask, jsonify, render_template_string, request, redirect, abort, send_file

# ==========================================
# TOURNAMENT HOST SETTINGS
# ==========================================
def _env_number(name, default):
    try:
        return float(os.environ.get(name, "") or default)
    except ValueError:
        return float(default)


# Optional local Windows tunnel. Keep tokens in environment variables.
CF_TOKEN = os.environ.get("CF_TOKEN", "")
TOURNAMENT_URL = os.environ.get("VANGUARD_PUBLIC_URL") or "https://mhurvanguard.online"

# Must be identical to BUILD_SECRET in MHUR_Scanner.py (change it on every client release)
BUILD_SECRET = os.environ.get("VANGUARD_BUILD_SECRET", "")
# After a new scanner release, the scanner before it keeps working until this time (unix seconds).
# deploy/rotate_secret.py sets both on the VM; a release with --revoke-old sets the time to now.
BUILD_SECRET_PREVIOUS = os.environ.get("VANGUARD_BUILD_SECRET_PREVIOUS", "")
PREVIOUS_SECRET_UNTIL = _env_number("VANGUARD_PREVIOUS_SECRET_UNTIL", 0)

MAX_LOBBIES = int(os.environ.get("VANGUARD_MAX_LOBBIES", "3"))            # concurrent lobbies allowed site-wide
MAX_LOBBY_PLAYERS = int(os.environ.get("VANGUARD_MAX_LOBBY_PLAYERS", "24"))  # live players per lobby (one 24-player bracket)
HOST_IDLE_SECONDS = 5 * 60
EMPTY_IDLE_SECONDS = 20 * 60

# Lobby abuse limits. All can be changed in /etc/vanguard.env without a code change.
LOBBY_MAX_SECONDS = int(_env_number("VANGUARD_LOBBY_MAX_HOURS", 10) * 3600)    # hard lifetime of one lobby
SOLO_IDLE_SECONDS = int(_env_number("VANGUARD_SOLO_IDLE_MINUTES", 45) * 60)     # players from only one connection
LOBBY_WARN_SECONDS = 15 * 60                                                    # dashboard warns this long before
PLAYERS_PER_ADDRESS = int(_env_number("VANGUARD_PLAYERS_PER_ADDRESS", 4))       # per lobby, per internet connection
LOBBY_CREATES_PER_HOUR = int(_env_number("VANGUARD_LOBBY_CREATES_PER_HOUR", 4))  # per internet connection
JOINS_PER_5_MIN = int(_env_number("VANGUARD_JOINS_PER_5_MIN", 30))              # session opens per connection
FAILED_JOINS_PER_10_MIN = int(_env_number("VANGUARD_FAILED_JOINS_PER_10_MIN", 10))  # wrong code / outdated build
# Bound memory even if players repeatedly reconnect or upload oversized reports.
MAX_LOBBY_RECORDS = MAX_LOBBY_PLAYERS * 2
MAX_SESSIONS = MAX_LOBBIES * MAX_LOBBY_PLAYERS * 2
SESSION_TTL = 180
TAKEOVER_GRACE = 20       # a tag heard from within this many seconds can't be re-claimed from another IP
TRUST_CLOUDFLARE = os.environ.get("VANGUARD_TRUST_CLOUDFLARE", "0") == "1"
# ==========================================

# ---------------------------------------------------------------------------
# Signed-heartbeat verification (was vanguard_server_auth.py - now built in)
# ---------------------------------------------------------------------------
HB_DEADLINE = 12          # seconds without an accepted heartbeat -> stale (client sends every ~3s)
MAX_SKEW = 90             # allowed client/server clock difference in seconds
MAX_AGE_MS = 8000         # scanner must have completed a cycle within this time before the heartbeat
MAX_GAP_MS = 15000        # largest tolerated scanner stall (process suspension) between cycles
START_SKEW = 60

# Fill these from your official build (the first heartbeat of a trusted machine shows them in info()["seen"]).
ALLOWED_CODE_FP = set()   # sha256 hex, from payload["fp"]
ALLOWED_EXE_SHA = set()   # sha256 hex, from payload["exe"]
HARD_FLAGS = {"stalled", "debugger", "pytrace", "threadtrace", "hb_restarted", "clock", "placeholder_rules"}


def _canon(d):
    return json.dumps(d, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _hex(value, length):
    return isinstance(value, str) and len(value) == length and all(c in string.hexdigits for c in value)


def _valid_start(body):
    return (isinstance(body, dict) and isinstance(body.get("name"), str)
            and 0 < len(body["name"]) <= 64 and body["name"] == body["name"].strip()
            and isinstance(body.get("ver"), str) and 0 < len(body["ver"]) <= 32
            and type(body.get("ts")) is int and _hex(body.get("cn"), 32)
            and _hex(body.get("proof"), 64) and isinstance(body.get("code"), str)
            and len(body["code"]) == 6 and all(c in string.ascii_uppercase + string.digits for c in body["code"])
            and (body.get("dev") is None or _hex(body.get("dev"), 32)))


GAME_STATES = ("checking", "done", "missing", "error")


def _valid_heartbeat(body):
    if not isinstance(body, dict) or not _hex(body.get("sid"), 32) or not _hex(body.get("mac"), 64):
        return False
    for key in ("seq", "ts", "cycles", "age_ms", "gap_ms"):
        if type(body.get(key)) is not int or not 0 <= body[key] <= 2 ** 63 - 1:
            return False
    if not _hex(body.get("chal"), 32) or not _hex(body.get("cn"), 16):
        return False
    for key, limit in (("name", 64), ("status", 200), ("timer", 16), ("manifest", 64),
                       ("sd", 64), ("proof", 64), ("fp", 64), ("exe", 64), ("ver", 32)):
        if not isinstance(body.get(key, ""), str) or len(body.get(key, "")) > limit:
            return False
    if body.get("state") not in ("IDLE", "INIT", "ACTIVE", "DQ", "STOPPED"):
        return False
    flags = body.get("flags", [])
    if not isinstance(flags, list) or len(flags) > 30 or any(not isinstance(f, str) or len(f) > 64 for f in flags):
        return False
    game = body.get("game")
    if game is not None:
        files = game.get("files", []) if isinstance(game, dict) else None
        if (not isinstance(game, dict) or game.get("state") not in GAME_STATES
                or not (game.get("digest", "") == "" or _hex(game.get("digest"), 64))
                or not isinstance(files, list) or len(files) > 8):
            return False
        for f in files:
            if (not isinstance(f, list) or len(f) != 3 or not isinstance(f[0], str) or len(f[0]) > 64
                    or type(f[1]) is not int or not 0 <= f[1] <= 2 ** 63 - 1 or not _hex(f[2], 64)):
                return False
    scan = body.get("scan")
    if scan is not None:
        if not isinstance(scan, dict) or not isinstance(scan.get("files"), list) or len(scan["files"]) > 400:
            return False
        for f in scan["files"]:
            if not isinstance(f, dict) or type(f.get("size", 0)) is not int or f.get("size", 0) < 0:
                return False
            for key, most in (("reasons", 6), ("notes", 4)):
                items = f.get(key, [])
                if (not isinstance(items, list) or len(items) > most
                        or any(not isinstance(r, list) or len(r) != 2 or any(not isinstance(v, str) for v in r) for r in items)):
                    return False
    return True


def _clean_scan(scan):
    # Store only fields used by the dashboard, each with a strict length bound.
    files = []
    for f in scan["files"]:
        files.append({"file": str(f.get("file", ""))[:120], "size": min(f.get("size", 0), 2 ** 63 - 1),
                      "verdict": str(f.get("verdict", ""))[:16], "sha": str(f.get("sha", ""))[:64],
                      "note": str(f.get("note", ""))[:200],
                      "reasons": [[c[:80], r[:200]] for c, r in f.get("reasons", [])],
                      "notes": [[c[:80], r[:240]] for c, r in f.get("notes", [])]})
    # the time is the server's own receive time, shown in each viewer's clock (the player's PC may be
    # in another time zone, which made "Scanned at" and "last update" disagree)
    return {"at": str(scan.get("at", ""))[:16], "at_ts": time.time(), "folder": str(scan.get("folder", ""))[:200],
            "files": files}


class _Session:
    def __init__(self, name, key, chal, lobby_id, ip="", device=""):
        self.name, self.key, self.chal, self.lobby_id, self.ip = name, key, chal, lobby_id, ip
        self.device = device       # hashed machine id from the client ("" for clients that send none)
        self.seq = 0
        self.prev_chal = ""
        self.last_resp = None
        self.last_http_reply = None
        self.last_request_mac = None
        self.last_seen = time.time()
        self.last_cycles = 0
        self.manifest = None
        self.trusted = True
        self.flags = []
        self.state = "INIT"
        self.seen = {}
        self.closed = False


OUTDATED_BUILD_ERROR = ("this version of Vanguard is no longer accepted. Download the newest one from "
                        + TOURNAMENT_URL.split("://", 1)[-1].rstrip("/"))


class VanguardAuth:
    def __init__(self, secret=None, previous=None, previous_until=0.0):
        s = secret or os.environ.get("VANGUARD_BUILD_SECRET", "")
        self.secret = s.encode() if isinstance(s, str) else s
        if len(self.secret) < 32 or self.secret.startswith(b"CHANGE-ME"):
            raise ValueError("Set VANGUARD_BUILD_SECRET (>=32 bytes), identical to the client build secret")
        # (secret, accepted until) - the current build forever, the previous one until its deadline
        self.accepted = [(self.secret, None)]
        prev = previous.encode() if isinstance(previous, str) else (previous or b"")
        if len(prev) >= 32 and prev != self.secret and previous_until and float(previous_until) > time.time():
            self.accepted.append((prev, float(previous_until)))
        self.sessions = {}          # sid -> _Session
        self.by_name = {}           # (lobby_id, name) -> sid (latest)
        self.lock = threading.Lock()

    def _hm(self, key, msg):
        return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).hexdigest()

    def signing_secret(self, body):
        """The accepted build secret that signed this start request, or None.
        Checked BEFORE the lobby code is looked up, so codes can't be probed without a real build."""
        try:
            name, cn, ts, ver = body["name"], body["cn"], int(body["ts"]), str(body["ver"])
            code, proof = str(body.get("code", "")), str(body["proof"])
            bytes.fromhex(cn)
        except Exception:
            return None
        # the lobby join code and the device id are part of the signed proof, so a tampered
        # client/MITM can't swap a player into another lobby or onto another PC's identity
        dev = (body.get("dev") or "").lower()
        msg = f"start|{name}|{cn}|{ts}|{ver}|{code}" + (f"|{dev}" if dev else "")
        now = time.time()
        for secret, until in self.accepted:
            if until is not None and now > until:
                continue
            if hmac.compare_digest(self._hm(secret, msg), proof):
                return secret
        return None

    # ---------- POST /api/session ----------
    def start_session(self, body, lobby_id, client_ip=""):
        if not _valid_start(body):
            return 400, {"ok": False, "error": "bad request"}
        try:
            name, cn, ts = body["name"], body["cn"], int(body["ts"])
            bytes.fromhex(cn)
        except Exception:
            return 400, {"ok": False, "error": "bad request"}
        dev = (body.get("dev") or "").lower()
        secret = self.signing_secret(body)
        if secret is None:
            return 403, {"ok": False, "error": OUTDATED_BUILD_ERROR}
        if abs(time.time() - ts) > START_SKEW:
            return 403, {"ok": False, "error": "your PC clock is wrong; set it to update automatically"}
        sn = secrets.token_bytes(32)
        key = hmac.new(secret, sn + bytes.fromhex(cn), hashlib.sha256).digest()
        sid, chal = secrets.token_hex(16), secrets.token_hex(16)
        with self.lock:
            now = time.time()
            for old_sid, old in list(self.sessions.items()):
                if now - old.last_seen > SESSION_TTL:
                    self.sessions.pop(old_sid, None)
                    if self.by_name.get((old.lobby_id, old.name)) == old_sid:
                        self.by_name.pop((old.lobby_id, old.name), None)
            old_sid = self.by_name.get((lobby_id, name))
            if old_sid is None and len(self.sessions) >= MAX_SESSIONS:
                return 429, {"ok": False, "error": "too many sessions; retry shortly"}
            if old_sid:
                old = self.sessions.get(old_sid)
                # Reconnecting from the SAME connection (restarted scanner) is fine. Taking over a tag
                # that is actively reporting from a DIFFERENT connection is how a rival could keep
                # kicking someone's Live Guard offline, so refuse it while the original is alive.
                if old and old.device and dev:
                    same_origin = old.device == dev               # same PC, whatever its address
                else:
                    same_origin = not (client_ip and old and old.ip) or old.ip == client_ip
                if old and not same_origin and not old.closed and now - old.last_seen < TAKEOVER_GRACE:
                    return 409, {"ok": False, "error": "that tag is already active in this lobby from another connection"}
                self.sessions.pop(old_sid, None)       # one current session per lobby/tag
            self.sessions[sid] = _Session(name, key, chal, lobby_id, client_ip, dev)
            self.by_name[(lobby_id, name)] = sid
        return 200, {"ok": True, "sid": sid, "sn": sn.hex(), "chal": chal,
                     "mac": self._hm(key, f"start|{sid}|{chal}")}

    # ---------- POST /api/ping (v2) ----------
    def heartbeat(self, body):
        if not _valid_heartbeat(body):
            return 400, {"ok": False, "error": "bad heartbeat"}
        body = dict(body)
        mac = str(body.pop("mac", ""))
        with self.lock:
            s = self.sessions.get(body.get("sid"))
            if not s:
                return 410, {"ok": False, "error": "unknown session"}     # client re-opens the session
            if not hmac.compare_digest(hmac.new(s.key, _canon(body), hashlib.sha256).hexdigest(), mac):
                s.trusted = False
                self._flag(s, "bad_mac")
                return 403, {"ok": False, "error": "bad mac"}
            try:
                seq = int(body["seq"])
            except Exception:
                return 400, {"ok": False, "error": "bad seq"}

            if body.get("name") != s.name:
                return 403, {"ok": False, "error": "session name mismatch"}
            # Retry only the exact signed bytes; a replay must not update dashboard state.
            if seq == s.seq and body.get("chal") == s.prev_chal and s.last_resp and mac == s.last_request_mac:
                return 200, dict(s.last_resp, _duplicate=True)  # no keep-alive by replay
            if seq != s.seq + 1 or body.get("chal") != s.chal:
                s.trusted = False
                self._flag(s, "replay_or_desync")
                return 409, {"ok": False, "error": "replay"}
            flags = set()
            if abs(time.time() - body["ts"]) > MAX_SKEW:
                flags.add("clock_skew")
            state = body.get("state", "")
            fl = set(body.get("flags", []))
            flags |= (fl & HARD_FLAGS)
            if state == "ACTIVE":
                cycles = int(body.get("cycles", 0))
                exp_proof = self._hm(s.key, f"{s.chal}|{cycles}|{body.get('manifest', '')}|{body.get('sd', '')}")
                if not hmac.compare_digest(exp_proof, str(body.get("proof", ""))):
                    flags.add("no_liveness_proof")
                if cycles <= s.last_cycles:
                    flags.add("scanner_not_advancing")
                s.last_cycles = max(s.last_cycles, cycles)
                if int(body.get("age_ms", 10 ** 9)) > MAX_AGE_MS:
                    flags.add("scanner_stale")
                if int(body.get("gap_ms", 0)) > MAX_GAP_MS:
                    flags.add("scanner_suspended")
                man = body.get("manifest", "")
                if not _hex(man, 64):
                    flags.add("missing_manifest")
                if s.manifest is None and man:
                    s.manifest = man                                      # lock-in at first ACTIVE heartbeat
                elif man != s.manifest:
                    flags.add("manifest_changed")
                if ALLOWED_CODE_FP and body.get("fp") not in ALLOWED_CODE_FP:
                    flags.add("unknown_code_fingerprint")
                if ALLOWED_EXE_SHA and body.get("exe") not in ALLOWED_EXE_SHA:
                    flags.add("unknown_client_binary")
            s.seen = {"fp": body.get("fp"), "exe": body.get("exe"), "ver": body.get("ver")}

            s.state = state
            s.flags = sorted(flags)
            s.trusted = not flags
            s.last_seen = time.time()
            s.closed = state == "STOPPED"
            s.prev_chal = s.chal
            s.seq = seq
            s.chal = secrets.token_hex(16)
            resp = {"ok": True, "chal": s.chal, "mac": self._hm(s.key, f"{body['sid']}|{seq}|{s.chal}"),
                    "trusted": s.trusted, "flags": s.flags}
            s.last_resp = resp
            s.last_http_reply = None
            s.last_request_mac = mac
            return 200, resp

    def drop_lobby(self, lobby_id):
        with self.lock:
            for sid, session in list(self.sessions.items()):
                if session.lobby_id == lobby_id:
                    self.sessions.pop(sid, None)
                    self.by_name.pop((lobby_id, session.name), None)

    def _flag(self, s, f):
        if f not in s.flags:
            s.flags.append(f)

    def lobby_of(self, sid):
        with self.lock:
            s = self.sessions.get(sid)
            return s.lobby_id if s else None

    def device_of(self, sid):
        with self.lock:
            s = self.sessions.get(sid)
            return s.device if s else ""

    def drop_name(self, lobby_id, name):
        """End the current session of one tag (host ban)."""
        with self.lock:
            sid = self.by_name.pop((lobby_id, name), None)
            self.sessions.pop(sid, None)

    def http_reply(self, sid, reply=None):
        with self.lock:
            session = self.sessions.get(sid)
            if session is None:
                return None
            if reply is not None:
                session.last_http_reply = dict(reply)
            return session.last_http_reply

    def is_retry(self, body):
        with self.lock:
            session = self.sessions.get(body["sid"])
            return (session is not None and body["seq"] == session.seq
                    and body["chal"] == session.prev_chal and body["mac"] == session.last_request_mac)

    # ---------- dashboard helpers ----------
    def info(self, lobby_id, name):
        with self.lock:
            s = self.sessions.get(self.by_name.get((lobby_id, name), ""))
            if not s:
                return None
            return {"trusted": s.trusted, "flags": list(s.flags), "state": s.state, "seen": dict(s.seen),
                    "stale": (not s.closed and s.state in ("INIT", "ACTIVE") and time.time() - s.last_seen > HB_DEADLINE)}

    def stale_players(self, lobby_id):
        now = time.time()
        with self.lock:
            return [s.name for sid, s in self.sessions.items()
                    if s.lobby_id == lobby_id and self.by_name.get((lobby_id, s.name)) == sid
                    and not s.closed and s.state in ("INIT", "ACTIVE") and now - s.last_seen > HB_DEADLINE]


# ---------------------------------------------------------------------------
# Lobbies: each one is its own tiny tournament room. A lobby's id is a long
# random token that doubles as its host access key (the same pattern a shared
# document link uses - knowing the link IS the permission, nobody can guess it,
# and it never needs to be typed). The join code is short and goes to players.
# ---------------------------------------------------------------------------
class RateLimiter:
    """Sliding-window counter per key, in memory. Keys are keyed hashes of addresses (addr_key),
    never the addresses themselves. Bounded: idle keys are dropped, and the table never grows
    past max_keys even under a flood of new addresses."""

    def __init__(self, limit, window, max_keys=20000, clock=time.monotonic):
        self.limit, self.window, self.max_keys, self.clock = int(limit), float(window), max_keys, clock
        self.hits = {}
        self.lock = threading.Lock()

    def _recent(self, key, now):
        q = self.hits.get(key)
        if q is None:
            return None
        while q and q[0] <= now - self.window:
            q.popleft()
        if not q:
            del self.hits[key]
            return None
        return q

    def blocked(self, key):
        """True once `limit` hits are inside the window (does not count as a hit)."""
        if self.limit <= 0:
            return False
        with self.lock:
            q = self._recent(key, self.clock())
            return q is not None and len(q) >= self.limit

    def add(self, key):
        if self.limit <= 0:
            return
        with self.lock:
            now = self.clock()
            q = self._recent(key, now)
            if q is None:
                if len(self.hits) >= self.max_keys:
                    for k in list(self.hits):
                        self._recent(k, now)
                    while len(self.hits) >= self.max_keys:          # still full: forget the oldest
                        self.hits.pop(next(iter(self.hits)))
                q = self.hits[key] = deque()
            q.append(now)

    def hit(self, key):
        """Count one attempt; False when it is over the limit (an attempt over the limit is not counted)."""
        if self.blocked(key):
            return False
        self.add(key)
        return True


CREATE_LIMIT = RateLimiter(LOBBY_CREATES_PER_HOUR, 3600)
JOIN_LIMIT = RateLimiter(JOINS_PER_5_MIN, 300)
FAILED_JOIN_LIMIT = RateLimiter(FAILED_JOINS_PER_10_MIN, 600)

lobbies_lock = threading.RLock()
lobbies = {}   # lobby_id -> dict


def _code(n, alphabet=string.ascii_uppercase + string.digits):
    return "".join(secrets.choice(alphabet) for _ in range(n))


def _reap_idle_lobbies_locked():
    for lobby_id in list(lobbies):
        get_lobby(lobby_id)


def new_lobby(name):
    with lobbies_lock:
        _reap_idle_lobbies_locked()
        if len(lobbies) >= MAX_LOBBIES:
            return None
        lobby_id = secrets.token_urlsafe(9)        # ~12 chars, URL-safe: this IS the host's private key
        join_code = _code(6)
        while any(l["join_code"] == join_code for l in lobbies.values()):
            join_code = _code(6)                    # practically never loops twice, but stay correct
        now = time.monotonic()
        lob = {"id": lobby_id, "name": (name or "Untitled Lobby")[:40], "join_code": join_code,
               "host_seen": now, "activity_seen": now, "created": now, "crowd_seen": now,
               "players": {}, "flagged": {}, "reports": {}, "roster": []}
        lobbies[lobby_id] = lob
        return lob


def get_lobby(lobby_id):
    with lobbies_lock:
        lobby = lobbies.get(lobby_id)
        if lobby is None:
            return None
        now = time.monotonic()
        if now >= lobby["host_seen"] + HOST_IDLE_SECONDS:
            close_lobby(lobby_id)
            return None
        if now >= lobby["activity_seen"] + EMPTY_IDLE_SECONDS:
            _reap_stale_players(lobby)
            if not _live_count(lobby):
                close_lobby(lobby_id)
                return None
        # Nobody can hold a lobby forever: a hard lifetime, and a lobby whose players all come from
        # one internet connection (one person running a scanner to keep it open) closes too.
        if LOBBY_MAX_SECONDS and now >= lobby.get("created", now) + LOBBY_MAX_SECONDS:
            close_lobby(lobby_id)
            return None
        if SOLO_IDLE_SECONDS:
            _note_crowd(lobby, now)
            if now >= lobby.get("crowd_seen", now) + SOLO_IDLE_SECONDS:
                close_lobby(lobby_id)
                return None
        return lobby


def _connected_addresses(lob, now=None):
    now = time.time() if now is None else now
    return {p.get("addr") or key for key, p in lob["players"].items() if _player_is_connected(p, now)}


def _note_crowd(lob, now_mono=None):
    """Remember the last time players from at least two different connections were connected."""
    if len(_connected_addresses(lob)) >= 2:
        lob["crowd_seen"] = time.monotonic() if now_mono is None else now_mono


def _address_is_full(lob, pkey, addr):
    """At most PLAYERS_PER_ADDRESS connected players per internet connection, so one person
    can't fill a bracket with extra scanners. A player already connected keeps their slot."""
    if not PLAYERS_PER_ADDRESS:
        return False
    now = time.time()
    player = lob["players"].get(pkey)
    if player is not None and _player_is_connected(player, now):
        return False
    same = sum(1 for p in lob["players"].values() if p.get("addr") == addr and _player_is_connected(p, now))
    return same >= PLAYERS_PER_ADDRESS


def lobby_notice(lob):
    """A warning for the host dashboard before a lobby closes by one of the abuse rules, else ''."""
    now = time.monotonic()
    left = []
    if LOBBY_MAX_SECONDS:
        rest = lob.get("created", now) + LOBBY_MAX_SECONDS - now
        if rest <= LOBBY_WARN_SECONDS * 4:
            hours = LOBBY_MAX_SECONDS / 3600
            left.append((rest, f"This lobby reaches its {hours:g}-hour limit and closes in {_minutes(rest)}. "
                               f"Host a new lobby for the next event."))
    if SOLO_IDLE_SECONDS and len(_connected_addresses(lob)) < 2:
        rest = lob.get("crowd_seen", now) + SOLO_IDLE_SECONDS - now
        if rest <= LOBBY_WARN_SECONDS:
            left.append((rest, f"Only one internet connection has players here. This lobby closes in {_minutes(rest)} "
                               f"unless a player on another connection starts Live Guard."))
    return min(left)[1] if left else ""


def _minutes(seconds):
    m = max(1, int(seconds // 60) + (1 if seconds % 60 else 0))
    return "1 minute" if m == 1 else f"{m} minutes"


def find_lobby_by_join_code(code):
    code = (code or "").strip().upper()
    if not code:
        return None
    with lobbies_lock:
        lobby_id = next((lid for lid, lobby in lobbies.items() if lobby["join_code"] == code), None)
        return get_lobby(lobby_id)


def close_lobby(lobby_id):
    with lobbies_lock:
        lobbies.pop(lobby_id, None)
        auth.drop_lobby(lobby_id)


def _pkey(device, ip):
    """Key a participant by PC when the client supplies a device id, so players behind one
    shared address (household, dorm, LAN event, VPN) no longer overwrite or ban each other."""
    return "d:" + device if device else ip


def _ban_key(lob, pkey, name):
    """A ban follows the PC and the tag: changing only one of them does not escape it."""
    if pkey in lob["flagged"]:
        return pkey
    tag = name.strip().lower()
    return next((k for k, f in lob["flagged"].items() if f.get("tag") and f["tag"] == tag), None)


def _parse_roster(text):
    tags, seen = [], set()
    for line in str(text).replace(",", "\n").splitlines():
        tag = line.strip()[:64]
        if tag and tag.lower() not in seen:
            seen.add(tag.lower())
            tags.append(tag)
    return tags[:MAX_LOBBY_RECORDS]


LOST_KEEP_SECONDS = 30 * 60   # a player who drops out DURING Live Guard stays on the dashboard this long
PLAYER_DISCONNECT_SECONDS = 8


def _reap_stale_players(lob):
    """Forget players who left. Someone who went quiet in the middle of a guarded match stays listed
    as 'Lost contact' for a while, so the host still sees it instead of the row silently vanishing."""
    now = time.time()
    dead = [ip for ip, d in lob["players"].items()
            if now - d["last_seen"] > (LOST_KEEP_SECONDS if d.get("guarded") else 60)]
    for ip in dead:
        del lob["players"][ip]


def _player_is_connected(player, now):
    deadline = HB_DEADLINE if player.get("guarded") else PLAYER_DISCONNECT_SECONDS
    return now - player["last_seen"] <= deadline


def _live_count(lob, now=None):
    if now is None:
        now = time.time()
    return sum(_player_is_connected(player, now) for player in lob["players"].values())


def _lobby_is_full(lob, pkey):
    """Only players who are actually connected take a slot. Someone listed as 'Lost contact'
    keeps their row for the host but must not stop a substitute from joining a full bracket."""
    now = time.time()
    player = lob["players"].get(pkey)
    if player is not None and _player_is_connected(player, now):
        return False
    return _live_count(lob, now) >= MAX_LOBBY_PLAYERS


LANDING_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Vanguard | The first anti-cheat for My Hero Ultra Rumble tournaments</title>
    <meta name="description" content="Vanguard is the first anti-cheat made for My Hero Ultra Rumble tournaments. Free for Windows. Cosmetic mods stay, gameplay mods and cheat tools get caught, and hosts see every player live.">
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Geist:wght@400;500;600&display=swap" rel="stylesheet">
    <style>
        :root {
            --bg: #0F1014;
            --surface: #16181D;
            --line: #26282F;
            --text: #EDEEF0;
            --soft: #A1A4AD;
            --faint: #6E717A;
            --red: #E5383B;
            --red-hover: #C92E31;
        }
        * { box-sizing: border-box; }
        body {
            margin: 0; background: var(--bg); color: var(--text);
            font: 400 16px/1.6 'Geist', 'Segoe UI', system-ui, sans-serif;
            -webkit-font-smoothing: antialiased;
        }
        a { color: inherit; }
        :focus-visible { outline: 2px solid var(--text); outline-offset: 3px; border-radius: 4px; }
        .wrap { max-width: 1040px; margin: 0 auto; padding: 0 24px; }

        .btn {
            display: inline-block; padding: 10px 18px; border-radius: 8px; border: 1px solid transparent;
            font: 500 15px/1.4 inherit; font-family: inherit; text-decoration: none; cursor: pointer;
        }
        .btn-red { background: var(--red); color: #fff; }
        .btn-red:hover { background: var(--red-hover); }
        .btn-line { border-color: var(--line); color: var(--text); background: none; }
        .btn-line:hover { border-color: var(--faint); }
        .btn[disabled] { background: var(--surface); color: var(--faint); cursor: not-allowed; }

        header { border-bottom: 1px solid var(--line); }
        header .wrap { display: flex; align-items: center; height: 60px; gap: 32px; }
        .brand { font-weight: 600; text-decoration: none; display: flex; align-items: center; gap: 8px; }
        .brand svg { width: 20px; height: 20px; }
        header nav { display: flex; gap: 24px; margin-left: auto; }
        header nav a { color: var(--soft); text-decoration: none; font-size: 14px; }
        header nav a:hover { color: var(--text); }
        .head-actions { display: flex; gap: 10px; }
        .head-actions .btn { padding: 8px 14px; font-size: 14px; }

        .hero { padding: 96px 0 72px; }
        .hero h1 { font-size: clamp(36px, 5.4vw, 56px); line-height: 1.08; font-weight: 600; letter-spacing: -0.025em; margin: 0 0 20px; max-width: 16em; }
        .hero p { font-size: 18px; color: var(--soft); max-width: 34em; margin: 0 0 32px; }
        .hero .actions { display: flex; flex-wrap: wrap; gap: 12px; align-items: center; }
        .hero .note { font-size: 14px; color: var(--faint); margin: 16px 0 0; }
        .hero .proof { position: relative; padding-left: 18px; font-size: 16px; color: var(--soft); margin: -12px 0 32px; }
        .hero .proof strong { color: var(--text); font-weight: 600; }
        .hero .proof::before { content: ""; position: absolute; left: 0; top: 0.62em; width: 8px; height: 8px; border-radius: 50%; background: #34D399; }
        .hero .hash { font-size: 13px; color: var(--faint); margin: 6px 0 0; max-width: 44em; }
        .hash code { font-family: Consolas, 'Cascadia Mono', monospace; font-size: 12px; color: var(--soft); overflow-wrap: anywhere; }
        .support { display: flex; align-items: center; justify-content: space-between; gap: 24px; flex-wrap: wrap; }
        .support p { color: var(--soft); margin: 0; max-width: 34em; }

        /* real screenshots of the scanner and the host dashboard */
        .shot { margin: 64px 0 0; border: 1px solid var(--line); border-radius: 12px; overflow: hidden; background: #0B0B10; }
        .shot img { display: block; width: 100%; height: auto; }
        .shot figcaption { padding: 12px 16px; border-top: 1px solid var(--line); color: var(--faint); font-size: 14px; }
        #dashboard .shot { margin-top: 0; }

        section { padding: 80px 0; border-top: 1px solid var(--line); }
        h2 { font-size: 28px; line-height: 1.2; font-weight: 600; letter-spacing: -0.015em; margin: 0 0 12px; }
        .lead { color: var(--soft); max-width: 36em; margin: 0 0 40px; }
        h3 { font-size: 16px; font-weight: 600; margin: 0 0 6px; }

        .cols { display: grid; grid-template-columns: 1fr 1fr; gap: 48px; }
        ul.plain { list-style: none; margin: 0; padding: 0; }
        ul.plain li { padding: 10px 0; border-bottom: 1px solid var(--line); color: var(--soft); }
        ul.plain li:first-child { border-top: 1px solid var(--line); }
        .tag { font-size: 14px; font-weight: 500; margin: 0 0 12px; display: flex; align-items: center; gap: 8px; }
        .tag::before { content: ""; width: 8px; height: 8px; border-radius: 50%; background: #34D399; }
        .tag.no::before { background: var(--red); }
        .small { font-size: 14px; color: var(--faint); margin: 16px 0 0; }

        ol.steps { list-style: none; margin: 0; padding: 0; display: grid; grid-template-columns: repeat(3, 1fr); gap: 40px; counter-reset: s; }
        ol.steps li { counter-increment: s; }
        ol.steps li::before { content: counter(s); display: block; color: var(--faint); font-size: 14px; margin-bottom: 10px; }
        ol.steps p, .grid p { color: var(--soft); margin: 0; }

        .grid { display: grid; grid-template-columns: 1fr 1fr; gap: 40px 48px; }

        .host { display: grid; grid-template-columns: 1fr 1fr; gap: 48px; align-items: start; }
        .host p { color: var(--soft); margin: 0 0 12px; }
        form { display: grid; gap: 10px; }
        label { font-size: 14px; font-weight: 500; }
        input { background: var(--surface); border: 1px solid var(--line); color: var(--text); font: 400 15px inherit; font-family: inherit; padding: 10px 12px; border-radius: 8px; outline: none; }
        input:focus { border-color: var(--faint); }
        form .btn { justify-self: start; }
        .slots { font-size: 14px; color: var(--faint); margin: 2px 0 0; }
        .error { color: #FF7A7C; font-size: 14px; margin: 0; }

        #faq h2 { margin-bottom: 24px; }
        details { border-bottom: 1px solid var(--line); max-width: 720px; }
        details:first-of-type { border-top: 1px solid var(--line); }
        summary { cursor: pointer; padding: 16px 0; font-weight: 500; list-style: none; }
        summary::-webkit-details-marker { display: none; }
        summary::after { content: "+"; float: right; color: var(--faint); }
        details[open] summary::after { content: "\\2212"; }
        details p { color: var(--soft); margin: 0 0 16px; max-width: 40em; }

        footer { border-top: 1px solid var(--line); padding: 32px 0 48px; font-size: 14px; color: var(--faint); }
        footer .wrap { display: flex; flex-wrap: wrap; justify-content: space-between; gap: 12px; }
        footer p { margin: 0; }

        @media (max-width: 800px) {
            header nav { display: none; }
            header .wrap { gap: 12px; }
            .head-actions { gap: 8px; }
            .head-actions .btn { padding: 7px 12px; }
            header .wrap { justify-content: space-between; }
            .hero { padding: 64px 0 56px; }
            .shot { margin-top: 48px; }
            section { padding: 64px 0; }
            .cols, .grid, .host { grid-template-columns: 1fr; gap: 32px; }
            ol.steps { grid-template-columns: 1fr; gap: 28px; }
        }
    </style>
    <link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Cpath d='M16 2 4 6.5v8.8C4 23 9.2 28 16 30c6.8-2 12-7 12-14.7V6.5L16 2Z' fill='%23E5383B'/%3E%3C/svg%3E">
</head>
<body>
<header>
    <div class="wrap">
        <a class="brand" href="/">
            <svg viewBox="0 0 32 32" aria-hidden="true"><path d="M16 2 4 6.5v8.8C4 23 9.2 28 16 30c6.8-2 12-7 12-14.7V6.5L16 2Z" fill="#E5383B"/></svg>
            Vanguard
        </a>
        <nav aria-label="Sections">
            <a href="#rules">What's allowed</a>
            <a href="#how">How it works</a>
            <a href="#privacy">Privacy</a>
            <a href="#faq">FAQ</a>
            <a href="#host">Host a lobby</a>
        </nav>
        <div class="head-actions">
            {% if donate_url %}<a class="btn btn-line" href="{{ donate_url }}" target="_blank" rel="noopener noreferrer">Donate</a>{% endif %}
            {% if has_download %}<a class="btn btn-red" href="/download">Download</a>{% endif %}
        </div>
    </div>
</header>

<main>
    <div class="hero">
        <div class="wrap">
            <h1>The first anti-cheat for My Hero Ultra Rumble tournaments</h1>
            <p>Cosmetic mods stay. Gameplay mods and cheat tools get caught. Hosts see every player's status live during the match.</p>
            {% if cheats_tested %}<p class="proof">Tested on <strong>{{ cheats_tested }} real MHUR cheat mods</strong>. It caught all {{ cheats_tested }}.</p>{% endif %}
            <div class="actions">
                {% if has_download %}<a class="btn btn-red" href="/download">Download for Windows</a>{% endif %}
                <a class="btn btn-line" href="#host">Host a lobby</a>
            </div>
            {% if download_paused %}<p class="note">An update is on the way &mdash; the download is paused for a moment. Hosting and joining lobbies still work.</p>{% else %}<p class="note">{% if has_download %}Free for Windows 10 and 11{% if download and download.size %}, {{ download.size }}{% endif %}. No account needed.{% else %}Get the scanner from your tournament host. It's free and needs no account.{% endif %}</p>{% endif %}
            {% if download and download.sha256 %}<p class="hash">SHA-256 <code>{{ download.sha256 }}</code></p>{% endif %}

            {% if shots.scanner %}
            <figure class="shot">
                <img src="/assets/scanner.webp" width="980" height="730" alt="The Vanguard scanner during a match: status Protected, 131 mod files checked, Live Guard running.">
            </figure>
            {% endif %}
        </div>
    </div>

    <section id="rules">
        <div class="wrap">
            <h2>Cosmetic mods stay. Gameplay mods don't.</h2>
            <p class="lead">Vanguard checks what each mod actually replaces, not its file name. Mods that change how the game looks or sounds are fine. Mods that change how it plays are not.</p>
            <div class="cols">
                <div>
                    <p class="tag">Allowed</p>
                    <ul class="plain">
                        <li>Skins and costumes</li>
                        <li>UI and HUD changes</li>
                        <li>Visual effects</li>
                        <li>Voice, music and sounds</li>
                        <li>Emotes</li>
                        <li>Stage swaps</li>
                    </ul>
                </div>
                <div>
                    <p class="tag no">Caught</p>
                    <ul class="plain">
                        <li>Damage, speed and other stat edits</li>
                        <li>Hitbox and range edits</li>
                        <li>Cooldown and skill changes</li>
                        <li>Edited attack animations</li>
                        <li>Cheat programs and injected tools</li>
                        <li>Changing mods during a match</li>
                    </ul>
                    <p class="small">Mods that touch core game files for a harmless reason, like a replay tool, are marked for review. The host decides.</p>
                </div>
            </div>
        </div>
    </section>

    <section id="how">
        <div class="wrap">
            <h2>How it works</h2>
            <p class="lead">Players need the scanner and a join code. Nobody needs an account.</p>
            <ol class="steps">
                <li>
                    <h3>The host opens a lobby</h3>
                    <p>Click Host a lobby on this site. You get a join code for players and a private link to your dashboard.</p>
                </li>
                <li>
                    <h3>Players start Live Guard</h3>
                    <p>Each player enters their tag and the join code in the scanner. Their mods are checked and the mod folder is locked.</p>
                </li>
                <li>
                    <h3>The host watches the dashboard</h3>
                    <p>Every player shows a live status. Flagged players show the reason, and the host can ban or un-ban them.</p>
                </li>
            </ol>
        </div>
    </section>

    {% if shots.dashboard %}
    <section id="dashboard">
        <div class="wrap">
            <h2>What the host sees</h2>
            <p class="lead">Every player's status updates live. Disqualified players jump to the top with the reason, and a click on a name opens their full scan report.</p>
            <figure class="shot">
                <img src="/assets/dashboard.webp" width="1180" height="900" loading="lazy" alt="The host dashboard: join code, player counts, and a player list with Protected, Disqualified and Disconnected statuses.">
                <figcaption>A lobby with demo players. Your dashboard link stays hidden on the page, so it's safe to stream.</figcaption>
            </figure>
        </div>
    </section>
    {% endif %}

    <section id="checks">
        <div class="wrap">
            <h2>What the scanner checks</h2>
            <p class="lead">Scanning happens on the player's PC. The server only gets the results.</p>
            <div class="grid">
                <div><h3>Mod folder</h3><p>Every .pak file in the Mods folder is opened and checked. Renaming a mod doesn't hide what's inside.</p></div>
                <div><h3>During the match</h3><p>The mod folder is locked, so files can't be swapped mid-match. Known cheat programs and tools loaded into the game are caught.</p></div>
                <div><h3>Deep PC scan</h3><p>An optional check of the whole PC: deleted, renamed and zipped mods, loaders in the game folder, older copies in Windows restore points, and traces of cheat tools that ran. Needs administrator rights for the full check.</p></div>
                <div><h3>Overlays and streaming</h3><p>Discord, OBS, Medal, Steam, NVIDIA and AMD overlays are recognized and allowed.</p></div>
            </div>
        </div>
    </section>

    <section id="privacy">
        <div class="wrap">
            <h2>Privacy</h2>
            <p class="lead">What the host can see, and what stays on your PC.</p>
            <div class="cols">
                <div>
                    <p class="tag">The host sees</p>
                    <ul class="plain">
                        <li>Your tag and Live Guard status</li>
                        <li>The files in your Mods folder and their results</li>
                        <li>Warnings from the scanner</li>
                        <li>An anonymous PC ID, used for bans</li>
                    </ul>
                </div>
                <div>
                    <p class="tag no">Nobody sees</p>
                    <ul class="plain">
                        <li>Your IP address</li>
                        <li>Deep PC scan results</li>
                        <li>Your other files, passwords or accounts</li>
                    </ul>
                </div>
            </div>
        </div>
    </section>

    <section id="host">
        <div class="wrap host">
            <div>
                <h2>Host a lobby</h2>
                <p>You get a join code for your players and a private link to your dashboard.</p>
                <p>Save the link. It's the only way back into your lobby, and anyone with it can manage the lobby.</p>
            </div>
            <form method="POST" action="/lobby/create">
                <label for="lobby-name">Lobby name</label>
                <input id="lobby-name" type="text" name="name" maxlength="40" placeholder="Winter Cup" autocomplete="off">
                <button class="btn btn-red" type="submit" {{ 'disabled' if full else '' }}>Host a lobby</button>
                {% if error %}<p class="error" role="alert">{{ error }}</p>{% endif %}
                <p class="slots">{% if full %}All {{ max_lobbies }} lobbies are in use. Try again when one ends.{% else %}{{ max_lobbies - count }} of {{ max_lobbies }} lobbies available.{% endif %}</p>
            </form>
        </div>
    </section>

    <section id="faq">
        <div class="wrap">
            <h2>FAQ</h2>
            <details>
                <summary>Will streaming on Discord or OBS get me flagged?</summary>
                <p>No. Discord, OBS, Medal, Steam, NVIDIA, AMD and MSI Afterburner overlays are recognized by their digital signature.</p>
            </details>
            <details>
                <summary>My mod was marked for review. Am I banned?</summary>
                <p>No. Review means the mod touches core game files, which some harmless tools also do. The host decides.</p>
            </details>
            <details>
                <summary>Why does Windows warn me when I open the scanner?</summary>
                <p>The scanner isn't code-signed yet, so Windows may warn about new versions. Click "More info", then "Run anyway". Only download it from this site or your tournament host.</p>
            </details>
            <details>
                <summary>Do I need to run it as administrator?</summary>
                <p>Only for the deep PC scan. The mod scan and Live Guard work without it.</p>
            </details>
            <details>
                <summary>How do I know my download is the real one?</summary>
                <p>Only download Vanguard from this site. To double-check the file, open PowerShell in your Downloads folder and run <code>Get-FileHash .\\MHUR_Scanner.exe</code>. The result must match the SHA-256 under the Download button exactly.</p>
            </details>
            <details>
                <summary>Is it free?</summary>
                <p>Yes, for players and hosts.{% if donate_url %} If Vanguard helped your tournament, you can support it on <a href="{{ donate_url }}" target="_blank" rel="noopener noreferrer">Ko-fi</a>.{% endif %}</p>
            </details>
        </div>
    </section>
{% if donate_url %}
<section id="support">
    <div class="wrap support">
        <div>
            <h2>Support Vanguard</h2>
            <p>Vanguard is free, with no ads and no accounts. If it helped your tournament, you can support its development on Ko-fi.</p>
        </div>
        <a class="btn btn-line" href="{{ donate_url }}" target="_blank" rel="noopener noreferrer">Donate on Ko-fi</a>
    </div>
</section>
{% endif %}
</main>

<footer>
    <div class="wrap">
        <p>Vanguard is a community project, not affiliated with Bandai Namco or Byking.</p>
        <p>Bugs and questions: astro_realll_94563 on Discord</p>
    </div>
</footer>
{% if error %}<script>location.hash = "host";</script>{% endif %}
</body>
</html>
"""

SITE_CSS = """
        :root {
            --bg: #0F1014; --surface: #16181D; --raised: #1C1E24; --line: #26282F; --line-strong: #33363F;
            --text: #EDEEF0; --soft: #A1A4AD; --faint: #6E717A;
            --red: #E5383B; --red-hover: #C92E31; --green: #34D399; --amber: #F59E0B; --cyan: #38BDF8;
        }
        * { box-sizing: border-box; }
        html { color-scheme: dark; }
        body { margin: 0; background: var(--bg); color: var(--text);
               font: 400 15px/1.55 'Geist', 'Segoe UI', system-ui, sans-serif; -webkit-font-smoothing: antialiased; }
        a { color: inherit; }
        :focus-visible { outline: 2px solid var(--text); outline-offset: 2px; border-radius: 4px; }
        .wrap { max-width: 1080px; margin: 0 auto; padding: 0 24px; }
        .mono { font-family: 'Geist Mono', Consolas, 'Cascadia Mono', monospace; font-variant-numeric: tabular-nums; }

        .topbar { border-bottom: 1px solid var(--line); }
        .topbar .wrap { display: flex; align-items: center; gap: 16px; height: 58px; }
        .brand { display: flex; align-items: center; gap: 8px; font-weight: 600; text-decoration: none; }
        .brand svg { width: 20px; height: 20px; }
        .topbar .end { margin-left: auto; display: flex; align-items: center; gap: 16px; }
        .live { display: flex; align-items: center; gap: 7px; font-size: 13px; color: var(--soft); }
        .live i { width: 7px; height: 7px; border-radius: 50%; background: var(--green); }
        .live.lost i { background: var(--amber); }

        .btn { display: inline-flex; align-items: center; justify-content: center; gap: 6px; padding: 7px 14px; border-radius: 8px;
               border: 1px solid var(--line-strong); background: none; color: var(--text); cursor: pointer;
               font: 500 14px/1.3 inherit; font-family: inherit; text-decoration: none; white-space: nowrap; }
        .btn:hover { border-color: var(--faint); }
        .btn-red { background: var(--red); border-color: var(--red); color: #fff; }
        .btn-red:hover { background: var(--red-hover); border-color: var(--red-hover); }
        .btn-quiet { border-color: transparent; color: var(--soft); padding: 5px 10px; }
        .btn-quiet:hover { color: var(--text); background: var(--raised); border-color: transparent; }
        .btn-danger:hover { color: #fff; background: var(--red); border-color: var(--red); }

        h1 { font-size: 30px; line-height: 1.15; font-weight: 600; letter-spacing: -0.02em; margin: 0; overflow-wrap: anywhere; }
        h2 { font-size: 16px; font-weight: 600; margin: 0; }
        .page-head { padding: 36px 0 24px; }
        .sub { color: var(--soft); margin: 6px 0 0; }
        .hint { color: var(--faint); font-size: 13px; margin: 0; }
        .label { color: var(--soft); font-size: 13px; font-weight: 500; margin: 0 0 8px; }
        .card { background: var(--surface); border: 1px solid var(--line); border-radius: 12px; }
        .pad { padding: 20px 22px; }
        .card-head { display: flex; align-items: baseline; justify-content: space-between; gap: 16px; padding: 18px 22px; border-bottom: 1px solid var(--line); }

        .pill { display: inline-flex; align-items: center; gap: 7px; font-weight: 500; white-space: nowrap; }
        .pill::before { content: ""; width: 8px; height: 8px; border-radius: 50%; background: currentColor; flex: none; }
        .ok { color: var(--green); } .bad { color: var(--red); } .warn { color: var(--amber); }
        .busy { color: var(--cyan); } .off { color: var(--faint); } .idle { color: var(--soft); }
        .note { color: var(--faint); font-size: 13px; margin-top: 2px; overflow-wrap: anywhere; }

        table { width: 100%; border-collapse: collapse; text-align: left; }
        th { color: var(--faint); font-size: 13px; font-weight: 500; padding: 12px 22px; border-bottom: 1px solid var(--line); }
        td { padding: 14px 22px; border-bottom: 1px solid var(--line); vertical-align: top; }
        tbody tr:last-child td { border-bottom: none; }
        .table-scroll { overflow-x: auto; }
        @media (max-width: 760px) {
            .wrap { padding: 0 16px; }
            h1 { font-size: 24px; }
            .page-head { padding: 28px 0 20px; }
            th, td { padding: 12px 14px; }
            .card-head, .pad { padding: 16px; }
        }
        @media (prefers-reduced-motion: no-preference) { .flash { animation: flash 1.2s ease-out; } }
        @keyframes flash { from { background: rgba(229,56,59,.18); } to { background: transparent; } }
"""

GONE_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8"><meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Vanguard | Lobby not found</title>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Geist:wght@400;500;600&family=Geist+Mono:wght@500&display=swap" rel="stylesheet">
    <style>
        :root {
            --bg: #0F1014; --surface: #16181D; --raised: #1C1E24; --line: #26282F; --line-strong: #33363F;
            --text: #EDEEF0; --soft: #A1A4AD; --faint: #6E717A;
            --red: #E5383B; --red-hover: #C92E31; --green: #34D399; --amber: #F59E0B; --cyan: #38BDF8;
        }
        * { box-sizing: border-box; }
        html { color-scheme: dark; }
        body { margin: 0; background: var(--bg); color: var(--text);
               font: 400 15px/1.55 'Geist', 'Segoe UI', system-ui, sans-serif; -webkit-font-smoothing: antialiased; }
        a { color: inherit; }
        :focus-visible { outline: 2px solid var(--text); outline-offset: 2px; border-radius: 4px; }
        .wrap { max-width: 1080px; margin: 0 auto; padding: 0 24px; }
        .mono { font-family: 'Geist Mono', Consolas, 'Cascadia Mono', monospace; font-variant-numeric: tabular-nums; }

        .topbar { border-bottom: 1px solid var(--line); }
        .topbar .wrap { display: flex; align-items: center; gap: 16px; height: 58px; }
        .brand { display: flex; align-items: center; gap: 8px; font-weight: 600; text-decoration: none; }
        .brand svg { width: 20px; height: 20px; }
        .topbar .end { margin-left: auto; display: flex; align-items: center; gap: 16px; }
        .live { display: flex; align-items: center; gap: 7px; font-size: 13px; color: var(--soft); }
        .live i { width: 7px; height: 7px; border-radius: 50%; background: var(--green); }
        .live.lost i { background: var(--amber); }

        .btn { display: inline-flex; align-items: center; justify-content: center; gap: 6px; padding: 7px 14px; border-radius: 8px;
               border: 1px solid var(--line-strong); background: none; color: var(--text); cursor: pointer;
               font: 500 14px/1.3 inherit; font-family: inherit; text-decoration: none; white-space: nowrap; }
        .btn:hover { border-color: var(--faint); }
        .btn-red { background: var(--red); border-color: var(--red); color: #fff; }
        .btn-red:hover { background: var(--red-hover); border-color: var(--red-hover); }
        .btn-quiet { border-color: transparent; color: var(--soft); padding: 5px 10px; }
        .btn-quiet:hover { color: var(--text); background: var(--raised); border-color: transparent; }
        .btn-danger:hover { color: #fff; background: var(--red); border-color: var(--red); }

        h1 { font-size: 30px; line-height: 1.15; font-weight: 600; letter-spacing: -0.02em; margin: 0; overflow-wrap: anywhere; }
        h2 { font-size: 16px; font-weight: 600; margin: 0; }
        .page-head { padding: 36px 0 24px; }
        .sub { color: var(--soft); margin: 6px 0 0; }
        .hint { color: var(--faint); font-size: 13px; margin: 0; }
        .label { color: var(--soft); font-size: 13px; font-weight: 500; margin: 0 0 8px; }
        .card { background: var(--surface); border: 1px solid var(--line); border-radius: 12px; }
        .pad { padding: 20px 22px; }
        .card-head { display: flex; align-items: baseline; justify-content: space-between; gap: 16px; padding: 18px 22px; border-bottom: 1px solid var(--line); }

        .pill { display: inline-flex; align-items: center; gap: 7px; font-weight: 500; white-space: nowrap; }
        .pill::before { content: ""; width: 8px; height: 8px; border-radius: 50%; background: currentColor; flex: none; }
        .ok { color: var(--green); } .bad { color: var(--red); } .warn { color: var(--amber); }
        .busy { color: var(--cyan); } .off { color: var(--faint); } .idle { color: var(--soft); }
        .note { color: var(--faint); font-size: 13px; margin-top: 2px; overflow-wrap: anywhere; }

        table { width: 100%; border-collapse: collapse; text-align: left; }
        th { color: var(--faint); font-size: 13px; font-weight: 500; padding: 12px 22px; border-bottom: 1px solid var(--line); }
        td { padding: 14px 22px; border-bottom: 1px solid var(--line); vertical-align: top; }
        tbody tr:last-child td { border-bottom: none; }
        .table-scroll { overflow-x: auto; }
        @media (max-width: 760px) {
            .wrap { padding: 0 16px; }
            h1 { font-size: 24px; }
            .page-head { padding: 28px 0 20px; }
            th, td { padding: 12px 14px; }
            .card-head, .pad { padding: 16px; }
        }
        @media (prefers-reduced-motion: no-preference) { .flash { animation: flash 1.2s ease-out; } }
        @keyframes flash { from { background: rgba(229,56,59,.18); } to { background: transparent; } }

        .gone { min-height: calc(100vh - 59px); display: grid; place-items: center; text-align: center; padding: 40px 16px; }
        .gone p { color: var(--soft); max-width: 26em; margin: 10px auto 24px; }
    </style>
    <link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Cpath d='M16 2 4 6.5v8.8C4 23 9.2 28 16 30c6.8-2 12-7 12-14.7V6.5L16 2Z' fill='%23E5383B'/%3E%3C/svg%3E">
</head>
<body>
<header class="topbar"><div class="wrap"><a class="brand" href="/" target="_blank" rel="noopener">
            <svg viewBox="0 0 32 32" aria-hidden="true"><path d="M16 2 4 6.5v8.8C4 23 9.2 28 16 30c6.8-2 12-7 12-14.7V6.5L16 2Z" fill="#E5383B"/></svg>
            Vanguard
        </a></div></header>
<main class="gone"><div>
    <h1>This lobby isn't running</h1>
    <p>The lobby may have ended or expired. Check the link or ask the host for a new one.</p>
    <a class="btn btn-red" href="/">Go to Vanguard</a>
</div></main>
</body></html>
"""

HOST_REFRESH_SCRIPT = """
        function setLive(ok) {
            const el = document.getElementById('live');
            if (!el) return;
            el.classList.toggle('lost', !ok);
            el.lastElementChild.textContent = ok ? 'Live' : 'Reconnecting';
        }
        function localTimes() {          // times arrive in UTC; show them in this viewer's own clock
            document.querySelectorAll('time[data-ts]').forEach(function (el) {
                const d = new Date(Number(el.dataset.ts) * 1000);
                if (!isNaN(d)) el.textContent = d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false });
            });
        }
        document.querySelectorAll('[data-live]').forEach(function (el) { el._raw = el.innerHTML; });
        localTimes();
        let refreshing = false;
        async function refresh() {
            if (refreshing || document.hidden) return;
            refreshing = true;
            try {
                const r = await fetch(location.pathname, { cache: 'no-store', credentials: 'same-origin' });
                if (r.status === 404) { location.reload(); return; }
                if (!r.ok) throw new Error(r.status);
                const doc = new DOMParser().parseFromString(await r.text(), 'text/html');
                document.querySelectorAll('[data-live]').forEach(function (el) {
                    const fresh = doc.querySelector('[data-live="' + el.dataset.live + '"]');
                    if (!fresh) return;
                    if (el._raw === undefined) el._raw = el.innerHTML;
                    if (fresh.innerHTML === el._raw) return;         // compare with what the server sent last
                    const opened = {};                               // keep the host's folds as they were
                    el.querySelectorAll('details[id]').forEach(function (d) { opened[d.id] = d.open; });
                    el._raw = fresh.innerHTML;
                    el.innerHTML = fresh.innerHTML;
                    el.querySelectorAll('details[id]').forEach(function (d) { if (d.id in opened) d.open = opened[d.id]; });
                });
                localTimes();
                if (window.afterRefresh) window.afterRefresh();
                setLive(true);
            } catch (e) { setLive(false); }
            finally { refreshing = false; }
        }
        document.addEventListener('visibilitychange', refresh);
        window.addEventListener('pageshow', function (event) {
            if (event.persisted) refresh();
        });
        // Visible pages already check in on refresh. Hidden tabs send a small request.
        const presenceTimer = setInterval(async function () {
            if (!document.hidden) return;
            try {
                const response = await fetch({{ url_for('host_presence', lobby_id=lobby_id)|tojson }}, {
                    method: 'POST', credentials: 'same-origin'
                });
                if (response.status === 404) clearInterval(presenceTimer);
            } catch (e) { /* Try again on the next interval. */ }
        }, 30000);
"""

LOBBY_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{{ lobby.name }} | Vanguard</title>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Geist:wght@400;500;600&family=Geist+Mono:wght@500&display=swap" rel="stylesheet">
    <style>
        :root {
            --bg: #0F1014; --surface: #16181D; --raised: #1C1E24; --line: #26282F; --line-strong: #33363F;
            --text: #EDEEF0; --soft: #A1A4AD; --faint: #6E717A;
            --red: #E5383B; --red-hover: #C92E31; --green: #34D399; --amber: #F59E0B; --cyan: #38BDF8;
        }
        * { box-sizing: border-box; }
        html { color-scheme: dark; }
        body { margin: 0; background: var(--bg); color: var(--text);
               font: 400 15px/1.55 'Geist', 'Segoe UI', system-ui, sans-serif; -webkit-font-smoothing: antialiased; }
        a { color: inherit; }
        :focus-visible { outline: 2px solid var(--text); outline-offset: 2px; border-radius: 4px; }
        .wrap { max-width: 1080px; margin: 0 auto; padding: 0 24px; }
        .mono { font-family: 'Geist Mono', Consolas, 'Cascadia Mono', monospace; font-variant-numeric: tabular-nums; }

        .topbar { border-bottom: 1px solid var(--line); }
        .topbar .wrap { display: flex; align-items: center; gap: 16px; height: 58px; }
        .brand { display: flex; align-items: center; gap: 8px; font-weight: 600; text-decoration: none; }
        .brand svg { width: 20px; height: 20px; }
        .topbar .end { margin-left: auto; display: flex; align-items: center; gap: 16px; }
        .live { display: flex; align-items: center; gap: 7px; font-size: 13px; color: var(--soft); }
        .live i { width: 7px; height: 7px; border-radius: 50%; background: var(--green); }
        .live.lost i { background: var(--amber); }

        .btn { display: inline-flex; align-items: center; justify-content: center; gap: 6px; padding: 7px 14px; border-radius: 8px;
               border: 1px solid var(--line-strong); background: none; color: var(--text); cursor: pointer;
               font: 500 14px/1.3 inherit; font-family: inherit; text-decoration: none; white-space: nowrap; }
        .btn:hover { border-color: var(--faint); }
        .btn-red { background: var(--red); border-color: var(--red); color: #fff; }
        .btn-red:hover { background: var(--red-hover); border-color: var(--red-hover); }
        .btn-quiet { border-color: transparent; color: var(--soft); padding: 5px 10px; }
        .btn-quiet:hover { color: var(--text); background: var(--raised); border-color: transparent; }
        .btn-danger:hover { color: #fff; background: var(--red); border-color: var(--red); }

        h1 { font-size: 30px; line-height: 1.15; font-weight: 600; letter-spacing: -0.02em; margin: 0; overflow-wrap: anywhere; }
        h2 { font-size: 16px; font-weight: 600; margin: 0; }
        .page-head { padding: 36px 0 24px; }
        .sub { color: var(--soft); margin: 6px 0 0; }
        .hint { color: var(--faint); font-size: 13px; margin: 0; }
        .notice { color: var(--amber); margin: 10px 0 6px; font-weight: 500; }
        .notice:empty { display: none; }
        .label { color: var(--soft); font-size: 13px; font-weight: 500; margin: 0 0 8px; }
        .card { background: var(--surface); border: 1px solid var(--line); border-radius: 12px; }
        .pad { padding: 20px 22px; }
        .card-head { display: flex; align-items: baseline; justify-content: space-between; gap: 16px; padding: 18px 22px; border-bottom: 1px solid var(--line); }

        .pill { display: inline-flex; align-items: center; gap: 7px; font-weight: 500; white-space: nowrap; }
        .pill::before { content: ""; width: 8px; height: 8px; border-radius: 50%; background: currentColor; flex: none; }
        .ok { color: var(--green); } .bad { color: var(--red); } .warn { color: var(--amber); }
        .busy { color: var(--cyan); } .off { color: var(--faint); } .idle { color: var(--soft); }
        .note { color: var(--faint); font-size: 13px; margin-top: 2px; overflow-wrap: anywhere; }

        table { width: 100%; border-collapse: collapse; text-align: left; }
        th { color: var(--faint); font-size: 13px; font-weight: 500; padding: 12px 22px; border-bottom: 1px solid var(--line); }
        td { padding: 14px 22px; border-bottom: 1px solid var(--line); vertical-align: top; }
        tbody tr:last-child td { border-bottom: none; }
        .table-scroll { overflow-x: auto; }
        @media (max-width: 760px) {
            .wrap { padding: 0 16px; }
            h1 { font-size: 24px; }
            .page-head { padding: 28px 0 20px; }
            th, td { padding: 12px 14px; }
            .card-head, .pad { padding: 16px; }
        }
        @media (prefers-reduced-motion: no-preference) { .flash { animation: flash 1.2s ease-out; } }
        @keyframes flash { from { background: rgba(229,56,59,.18); } to { background: transparent; } }

        .top { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 1.3fr); gap: 16px; }
        .code-row { display: flex; align-items: center; gap: 14px; flex-wrap: wrap; }
        .code { font-size: 34px; font-weight: 500; letter-spacing: .12em; color: var(--cyan); line-height: 1.1; }
        .join .hint { margin-top: 10px; }
        .stats { display: grid; grid-template-columns: repeat(3, minmax(0, 1fr)); }
        .stats > div { padding: 20px 22px; }
        .stats > div + div { border-left: 1px solid var(--line); }
        .stats .n { display: block; font-size: 34px; font-weight: 500; line-height: 1.1; }
        .stats .k { display: block; color: var(--soft); font-size: 13px; margin-top: 6px; }
        .private { display: flex; align-items: center; gap: 20px; margin-top: 16px; flex-wrap: wrap; }
        .private .text { flex: 1 1 260px; min-width: 0; }
        .private .label { margin: 0; color: var(--text); }
        .private code { flex: 1 1 280px; min-width: 0; background: var(--bg); border: 1px solid var(--line); border-radius: 8px; padding: 8px 12px;
                        font-size: 13px; color: var(--soft); overflow-wrap: anywhere; }
        .private .actions { display: flex; gap: 8px; }
        .players { margin-top: 16px; }
        .players table { min-width: 640px; }
        .players td.name { font-weight: 600; font-size: 16px; }
        .players td.name a { text-decoration: none; border-bottom: 1px solid var(--line-strong); }
        .players td.name a:hover { border-color: var(--text); }
        .players td.name span { color: var(--soft); }
        .players td.time { color: var(--soft); white-space: nowrap; }
        .players td.seen { color: var(--faint); font-size: 14px; white-space: nowrap; }
        .players td.act { text-align: right; width: 1%; white-space: nowrap; }
        .players tr.row-bad { background: rgba(229,56,59,.06); }
        .empty { padding: 44px 22px; text-align: center; color: var(--soft); }
        .empty strong { color: var(--cyan); letter-spacing: .1em; font-weight: 500; }
        details.roster { margin: 16px 0 48px; }
        details.roster summary { cursor: pointer; list-style: none; display: flex; align-items: baseline; gap: 10px; padding: 18px 22px; }
        details.roster summary::-webkit-details-marker { display: none; }
        details.roster summary::after { content: "+"; margin-left: auto; color: var(--faint); font-size: 18px; line-height: 1; }
        details.roster[open] summary::after { content: "\\2212"; }
        details.roster .body { padding: 0 22px 20px; }
        details.roster p { color: var(--soft); margin: 0 0 12px; max-width: 46em; }
        textarea { width: 100%; min-height: 110px; resize: vertical; background: var(--bg); color: var(--text); border: 1px solid var(--line);
                   border-radius: 8px; padding: 10px 12px; font: 400 14px/1.6 inherit; font-family: inherit; }
        textarea:focus { outline: none; border-color: var(--faint); }
        .roster .row { display: flex; justify-content: space-between; align-items: center; gap: 12px; margin-top: 10px; }
        @media (max-width: 860px) {
            .top { grid-template-columns: 1fr; }
        }
        @media (max-width: 520px) {
            .players table { min-width: 460px; }
            .players th:nth-child(4), .players td.seen { display: none; }
            .stats > div { padding: 16px 14px; }
            .stats .n, .code { font-size: 28px; }
            .live { display: none; }
        }
    </style>
    <link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Cpath d='M16 2 4 6.5v8.8C4 23 9.2 28 16 30c6.8-2 12-7 12-14.7V6.5L16 2Z' fill='%23E5383B'/%3E%3C/svg%3E">
</head>
<body>
<header class="topbar"><div class="wrap">
    <a class="brand" href="/" target="_blank" rel="noopener">
            <svg viewBox="0 0 32 32" aria-hidden="true"><path d="M16 2 4 6.5v8.8C4 23 9.2 28 16 30c6.8-2 12-7 12-14.7V6.5L16 2Z" fill="#E5383B"/></svg>
            Vanguard
        </a>
    <div class="end">
        <span class="live" id="live" role="status"><i></i><span>Live</span></span>
        <button class="btn btn-danger" data-action="close">End lobby</button>
    </div>
</div></header>

<main class="wrap">
    <div class="page-head">
        <h1>{{ lobby.name }}</h1>
        <p class="sub" data-live="sub">{{ player_count }} of {{ max_players }} players connected{% if roster_count %} &middot; {{ roster_count }} on the roster{% endif %}</p>
        <p class="notice" data-live="notice" role="status">{{ notice }}</p>
        <p class="hint">Keep a host page open. Lobbies close after five minutes without a host connection, after 20 minutes without players, and when only one internet connection has players for a while.</p>
    </div>

    <div class="top">
        <section class="card pad join">
            <p class="label">Join code</p>
            <div class="code-row">
                <span class="code mono">{{ lobby.join_code }}</span>
                <button class="btn" data-copy="{{ lobby.join_code }}">Copy</button>
            </div>
            <p class="hint">Players type this into the Lobby code box in the scanner.</p>
        </section>
        <section class="card stats" data-live="stats" aria-label="Player counts">
            <div><span class="n ok">{{ counts.ok }}</span><span class="k">Protected</span></div>
            <div><span class="n {{ 'bad' if counts.bad else '' }}">{{ counts.bad }}</span><span class="k">Disqualified</span></div>
            <div><span class="n {{ 'warn' if counts.other else '' }}">{{ counts.other }}</span><span class="k">Not protected</span></div>
        </section>
    </div>

    <section class="card pad private">
        <div class="text">
            <p class="label">Your dashboard link</p>
            <p class="hint">Anyone with it can manage this lobby. It stays hidden here so it doesn't end up on stream.</p>
        </div>
        <code id="plink" data-url="{{ dashboard_url }}" data-masked="{{ dashboard_masked }}">{{ dashboard_masked }}</code>
        <div class="actions">
            <button class="btn" data-action="reveal" aria-controls="plink">Show</button>
            <button class="btn" data-copy="{{ dashboard_url }}">Copy</button>
        </div>
    </section>

    <section class="card players">
        <div class="card-head"><h2>Players</h2><p class="hint">Click a name to see their full scan report.</p></div>
        <div class="table-scroll" data-live="players">
            {% if players %}
            <table>
                <thead><tr><th>Player</th><th>Status</th><th>Live Guard time</th><th>Last update</th><th></th></tr></thead>
                <tbody>
                {% for p in players %}
                <tr class="row-{{ p.css }}" data-key="{{ p.pid or p.name }}" data-css="{{ p.css }}">
                    <td class="name">{% if p.pid %}<a href="/lobby/{{ lobby.id }}/player/{{ p.pid }}">{{ p.name }}</a>{% else %}<span>{{ p.name }}</span>{% endif %}</td>
                    <td><span class="pill {{ p.css }}" title="{{ p.status }}">{{ p.label }}</span>{% if p.note %}<div class="note">{{ p.note }}</div>{% endif %}</td>
                    <td class="time mono">{{ p.timer }}</td>
                    <td class="seen">{{ p.last_seen_str }}{% if p.seen_ts %} {{ p.seen_ts|clock }}{% endif %}</td>
                    <td class="act">
                        {% if p.is_permanent %}<button class="btn btn-quiet" data-action="unban" data-pid="{{ p.pid }}">Revoke ban</button>
                        {% elif p.pid %}<button class="btn btn-quiet" data-action="ban" data-pid="{{ p.pid }}" data-name="{{ p.name }}">Ban</button>{% endif %}
                    </td>
                </tr>
                {% endfor %}
                </tbody>
            </table>
            {% else %}
            <div class="empty">No players yet. Share the join code <strong class="mono">{{ lobby.join_code }}</strong> with your players.</div>
            {% endif %}
        </div>
    </section>

    <details class="card roster">
        <summary><h2>Roster</h2><span class="hint">{{ roster_count ~ ' tag' ~ ('' if roster_count == 1 else 's') if roster_count else 'Optional' }}</span></summary>
        <div class="body">
            <p>Only the tags listed here can join, so nobody can play under someone else's tag. Capitals don't matter. Leave it empty to let anyone with the join code in.</p>
            <textarea id="roster" placeholder="One tag per line" spellcheck="false">{{ roster_text }}</textarea>
            <div class="row">
                <p class="hint" id="roster-msg">Listed players show in the table until they connect.</p>
                <button class="btn" data-action="roster">Save roster</button>
            </div>
        </div>
    </details>
</main>

<script>
""" + HOST_REFRESH_SCRIPT + """
        function copyText(text, button) {
            const done = function () { const t = button.textContent; button.textContent = 'Copied'; setTimeout(function () { button.textContent = t; }, 1500); };
            if (navigator.clipboard && window.isSecureContext) { navigator.clipboard.writeText(text).then(done); return; }
            const area = document.createElement('textarea');
            area.value = text; document.body.appendChild(area); area.select();
            try { document.execCommand('copy'); done(); } finally { area.remove(); }
        }

    const base = '/lobby/{{ lobby.id }}/';
    function post(path, body) {
        return fetch(base + path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body || {}) });
    }
    let seenBad = new Set(Array.from(document.querySelectorAll('tr.row-bad')).map(function (r) { return r.dataset.key; }));
    window.afterRefresh = function () {     // briefly highlight a player who was just disqualified
        document.querySelectorAll('tr.row-bad').forEach(function (r) {
            if (!seenBad.has(r.dataset.key)) { r.classList.add('flash'); seenBad.add(r.dataset.key); }
        });
    };
    document.addEventListener('click', function (e) {
        const b = e.target.closest('button');
        if (!b) return;
        if (b.dataset.copy !== undefined) { copyText(b.dataset.copy, b); return; }
        const act = b.dataset.action;
        if (act === 'reveal') {
            const el = document.getElementById('plink'), show = el.textContent === el.dataset.masked;
            el.textContent = show ? el.dataset.url : el.dataset.masked;
            b.textContent = show ? 'Hide' : 'Show';
        } else if (act === 'ban') {
            if (confirm('Ban ' + b.dataset.name + ' from this lobby? Their PC and tag stay banned until you revoke it.'))
                post('ban', { pid: b.dataset.pid }).then(refresh);
        } else if (act === 'unban') {
            post('unban', { pid: b.dataset.pid }).then(refresh);
        } else if (act === 'roster') {
            const msg = document.getElementById('roster-msg');
            post('roster', { tags: document.getElementById('roster').value })
                .then(function (r) { return r.json(); })
                .then(function (d) { msg.textContent = d.count ? 'Saved. ' + d.count + ' tag(s) on the roster.' : 'Saved. Anyone with the join code can join.'; refresh(); })
                .catch(function () { msg.textContent = 'Could not save. Check the list and try again.'; });
        } else if (act === 'close') {
            if (confirm('End this lobby? Players stop reporting in and this link stops working.'))
                fetch(base + 'close', { method: 'POST' }).then(function () { location.href = '/'; });
        }
    });
    setInterval(refresh, 3000);
</script>
</body>
</html>
"""

DETAIL_TEMPLATE = """
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{{ r.name }} | Vanguard</title>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Geist:wght@400;500;600&family=Geist+Mono:wght@500&display=swap" rel="stylesheet">
    <style>
        :root {
            --bg: #0F1014; --surface: #16181D; --raised: #1C1E24; --line: #26282F; --line-strong: #33363F;
            --text: #EDEEF0; --soft: #A1A4AD; --faint: #6E717A;
            --red: #E5383B; --red-hover: #C92E31; --green: #34D399; --amber: #F59E0B; --cyan: #38BDF8;
        }
        * { box-sizing: border-box; }
        html { color-scheme: dark; }
        body { margin: 0; background: var(--bg); color: var(--text);
               font: 400 15px/1.55 'Geist', 'Segoe UI', system-ui, sans-serif; -webkit-font-smoothing: antialiased; }
        a { color: inherit; }
        :focus-visible { outline: 2px solid var(--text); outline-offset: 2px; border-radius: 4px; }
        .wrap { max-width: 1080px; margin: 0 auto; padding: 0 24px; }
        .mono { font-family: 'Geist Mono', Consolas, 'Cascadia Mono', monospace; font-variant-numeric: tabular-nums; }

        .topbar { border-bottom: 1px solid var(--line); }
        .topbar .wrap { display: flex; align-items: center; gap: 16px; height: 58px; }
        .brand { display: flex; align-items: center; gap: 8px; font-weight: 600; text-decoration: none; }
        .brand svg { width: 20px; height: 20px; }
        .topbar .end { margin-left: auto; display: flex; align-items: center; gap: 16px; }
        .live { display: flex; align-items: center; gap: 7px; font-size: 13px; color: var(--soft); }
        .live i { width: 7px; height: 7px; border-radius: 50%; background: var(--green); }
        .live.lost i { background: var(--amber); }

        .btn { display: inline-flex; align-items: center; justify-content: center; gap: 6px; padding: 7px 14px; border-radius: 8px;
               border: 1px solid var(--line-strong); background: none; color: var(--text); cursor: pointer;
               font: 500 14px/1.3 inherit; font-family: inherit; text-decoration: none; white-space: nowrap; }
        .btn:hover { border-color: var(--faint); }
        .btn-red { background: var(--red); border-color: var(--red); color: #fff; }
        .btn-red:hover { background: var(--red-hover); border-color: var(--red-hover); }
        .btn-quiet { border-color: transparent; color: var(--soft); padding: 5px 10px; }
        .btn-quiet:hover { color: var(--text); background: var(--raised); border-color: transparent; }
        .btn-danger:hover { color: #fff; background: var(--red); border-color: var(--red); }

        h1 { font-size: 30px; line-height: 1.15; font-weight: 600; letter-spacing: -0.02em; margin: 0; overflow-wrap: anywhere; }
        h2 { font-size: 16px; font-weight: 600; margin: 0; }
        .page-head { padding: 36px 0 24px; }
        .sub { color: var(--soft); margin: 6px 0 0; }
        .hint { color: var(--faint); font-size: 13px; margin: 0; }
        .label { color: var(--soft); font-size: 13px; font-weight: 500; margin: 0 0 8px; }
        .card { background: var(--surface); border: 1px solid var(--line); border-radius: 12px; }
        .pad { padding: 20px 22px; }
        .card-head { display: flex; align-items: baseline; justify-content: space-between; gap: 16px; padding: 18px 22px; border-bottom: 1px solid var(--line); }

        .pill { display: inline-flex; align-items: center; gap: 7px; font-weight: 500; white-space: nowrap; }
        .pill::before { content: ""; width: 8px; height: 8px; border-radius: 50%; background: currentColor; flex: none; }
        .ok { color: var(--green); } .bad { color: var(--red); } .warn { color: var(--amber); }
        .busy { color: var(--cyan); } .off { color: var(--faint); } .idle { color: var(--soft); }
        .note { color: var(--faint); font-size: 13px; margin-top: 2px; overflow-wrap: anywhere; }

        table { width: 100%; border-collapse: collapse; text-align: left; }
        th { color: var(--faint); font-size: 13px; font-weight: 500; padding: 12px 22px; border-bottom: 1px solid var(--line); }
        td { padding: 14px 22px; border-bottom: 1px solid var(--line); vertical-align: top; }
        tbody tr:last-child td { border-bottom: none; }
        .table-scroll { overflow-x: auto; }
        @media (max-width: 760px) {
            .wrap { padding: 0 16px; }
            h1 { font-size: 24px; }
            .page-head { padding: 28px 0 20px; }
            th, td { padding: 12px 14px; }
            .card-head, .pad { padding: 16px; }
        }
        @media (prefers-reduced-motion: no-preference) { .flash { animation: flash 1.2s ease-out; } }
        @keyframes flash { from { background: rgba(229,56,59,.18); } to { background: transparent; } }

        .status-card { display: flex; align-items: center; justify-content: space-between; gap: 24px; flex-wrap: wrap; }
        .status-card .big { font-size: 22px; font-weight: 600; }
        .status-card .big.pill::before { width: 10px; height: 10px; }
        .status-card .timer { text-align: right; }
        .status-card .timer .mono { font-size: 26px; font-weight: 500; display: block; line-height: 1.1; }
        .status-card.is-bad { border-color: rgba(229,56,59,.55); }
        .status-card.is-ok { border-color: rgba(52,211,153,.45); }
        .why { margin-top: 16px; border-left: 3px solid var(--red); background: rgba(229,56,59,.07); border-radius: 8px; padding: 14px 16px; }
        .why strong { color: var(--red); font-weight: 600; }
        .why div { margin-top: 4px; color: var(--soft); white-space: pre-wrap; overflow-wrap: anywhere; }
        .facts { display: grid; grid-template-columns: repeat(5, minmax(0, 1fr)); margin-top: 16px; }
        .facts > div { padding: 16px 22px; min-width: 0; }
        .facts > div + div { border-left: 1px solid var(--line); }
        .k { color: var(--faint); font-size: 13px; }
        .v { font-weight: 500; margin-top: 2px; overflow-wrap: anywhere; word-break: normal; }
        .section { margin-top: 16px; }
        .list { margin: 0; padding: 14px 22px 16px 40px; color: var(--soft); }
        .list li { margin: 4px 0; overflow-wrap: anywhere; }
        .list li.bad { color: var(--red); } .list li.warn { color: var(--amber); }
        .scan-meta { display: flex; flex-wrap: wrap; justify-content: space-between; gap: 10px 20px; padding: 14px 22px; border-bottom: 1px solid var(--line); }
        .scan-meta .folder-path { color: var(--faint); font-size: 13px; overflow-wrap: anywhere; min-width: 0; }
        .scan-meta label { display: flex; align-items: center; gap: 8px; color: var(--soft); font-size: 14px; cursor: pointer; white-space: nowrap; }
        .counts { display: flex; gap: 18px; flex-wrap: wrap; font-size: 14px; color: var(--soft); }
        .report-scroll { width: 100%; overflow-x: auto; }
        .mods-table { table-layout: fixed; min-width: 720px; font-size: 14px; }
        .mods-table col:nth-child(1) { width: 32%; } .mods-table col:nth-child(2) { width: 13%; }
        .mods-table col:nth-child(3) { width: 31%; } .mods-table col:nth-child(4) { width: 9%; } .mods-table col:nth-child(5) { width: 15%; }
        .mods-table td { overflow-wrap: anywhere; word-break: normal; padding: 11px 16px; }
        .mods-table th { padding: 11px 16px; }
        .mods-table td.file { font-weight: 500; }
        .size-cell { white-space: nowrap; color: var(--faint); }
        .hash-cell code { font-size: 12px; color: var(--faint); white-space: nowrap; cursor: help; }
        .reason { font-size: 13px; } .reason + .reason { margin-top: 4px; }
        .reason code { color: inherit; font-family: Consolas, monospace; font-size: 12px; }
        .reason.red { color: var(--red); } .reason.amber { color: var(--amber); } .reason.dim { color: var(--faint); }
        .verdict { display: inline-block; padding: 2px 8px; border-radius: 6px; font-size: 13px; font-weight: 500; white-space: nowrap; }
        .verdict.bad { background: rgba(229,56,59,.14); } .verdict.ok { background: rgba(52,211,153,.1); }
        .verdict.warn { background: rgba(245,158,11,.12); } .verdict.busy { background: rgba(56,189,248,.12); }
        .verdict.idle { background: var(--raised); }
        body.hide-clean tr.is-clean { display: none; }
        .counts .low, .reason.low, .short.low { color: #E5C07B; }
        .bucket { border-top: 1px solid var(--line); }
        .bucket > summary { list-style: none; cursor: pointer; padding: 14px 22px; font-weight: 600; display: flex; gap: 10px; align-items: center; }
        .bucket > summary::-webkit-details-marker, .item > summary::-webkit-details-marker { display: none; }
        .bucket > summary::before, .item > summary::before { content: ''; flex: none; width: 6px; height: 6px; margin: 0 4px 0 2px; border-right: 2px solid var(--faint); border-bottom: 2px solid var(--faint); transform: rotate(-45deg); transition: transform .15s; align-self: center; }
        .bucket[open] > summary::before, .item[open] > summary::before { transform: rotate(45deg); }
        .bucket.high > summary { color: var(--red); } .bucket.low > summary { color: #E5C07B; } .bucket.safe > summary { color: var(--green); }
        .bucket .n { color: var(--faint); font-weight: 500; }
        .bucket summary:focus-visible { outline: 2px solid var(--cyan); outline-offset: -2px; }
        .items { padding: 0 22px 14px 44px; }
        .item { padding: 6px 0; }
        .bucket.high .item + .item { margin-top: 10px; padding-top: 14px; border-top: 1px dashed var(--line); }
        .item > summary { list-style: none; cursor: pointer; display: flex; gap: 10px; align-items: baseline; flex-wrap: wrap; font-size: 14px; }
        .item .fname { font-weight: 500; overflow-wrap: anywhere; min-width: 0; }
        .item .short { font-size: 13px; } .short.red { color: var(--red); } .short.amber { color: var(--amber); }
        .item-body { padding: 8px 0 4px 22px; }
        .item-body .meta { color: var(--faint); font-size: 12px; margin-top: 6px; overflow-wrap: anywhere; }
        .item-body .meta code { font-family: Consolas, monospace; }
        .verdict.low { background: rgba(229,192,123,.12); color: #E5C07B; }
        .none { color: var(--faint); font-size: 14px; padding: 4px 0; }
        @media (prefers-reduced-motion: reduce) { .bucket > summary::before, .item > summary::before { transition: none; } }
        .history td { padding: 10px 22px; font-size: 14px; }
        .history td.t { color: var(--faint); width: 1%; white-space: nowrap; }
        .empty { padding: 28px 22px; color: var(--soft); }
        main { padding-bottom: 56px; }
        @media (max-width: 760px) {
            .facts { grid-template-columns: repeat(2, minmax(0, 1fr)); }
            .facts > div:nth-child(odd) { border-left: none; }
            .facts > div:nth-child(n+3) { border-top: 1px solid var(--line); }
            .facts > div { padding: 14px 16px; }
            .status-card .timer { text-align: left; }
        }
    </style>
    <link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 32 32'%3E%3Cpath d='M16 2 4 6.5v8.8C4 23 9.2 28 16 30c6.8-2 12-7 12-14.7V6.5L16 2Z' fill='%23E5383B'/%3E%3C/svg%3E">
</head>
<body>
<header class="topbar"><div class="wrap">
    <a class="brand" href="/" target="_blank" rel="noopener">
            <svg viewBox="0 0 32 32" aria-hidden="true"><path d="M16 2 4 6.5v8.8C4 23 9.2 28 16 30c6.8-2 12-7 12-14.7V6.5L16 2Z" fill="#E5383B"/></svg>
            Vanguard
        </a>
    <div class="end">
        <span class="live" id="live" role="status"><i></i><span>Live</span></span>
        <a class="btn" href="/lobby/{{ lobby_id }}">Back to lobby</a>
    </div>
</div></header>

<main class="wrap">
    <div class="page-head">
        <h1>{{ r.name }}</h1>
        <p class="sub" data-live="updated">Scan report &middot; last update {{ r.updated|clock }}</p>
    </div>

    <div data-live="summary">
        <section class="card pad status-card {{ 'is-' ~ r.css if r.css in ('ok', 'bad') else '' }}">
            <div>
                <div class="big pill {{ r.css }}" title="{{ r.status }}">{{ r.label }}</div>
                {% if r.note %}<div class="note" style="font-size:14px; margin-top:4px">{{ r.note }}</div>{% endif %}
            </div>
            <div class="timer"><span class="mono">{{ r.timer }}</span><span class="k">Live Guard time</span></div>
        </section>

        {% if r.banned or r.viol %}
        <div class="why">
            {% if r.banned %}<strong>Disqualified at {{ r.banned.flagged_at|clock }}</strong>{% if not r.viol %}<div>{{ r.ban_reason }}</div>{% endif %}{% endif %}
            {% if r.viol %}<div>{{ r.viol_reason }}{% if r.viol.detail %}: {{ r.viol.detail }}{% endif %}</div>{% endif %}
        </div>
        {% endif %}

        <section class="card facts">
            <div><div class="k">Server check</div>
                <div class="v {{ 'ok' if r.trusted else 'bad' }}" data-trust="{{ 'TRUSTED' if r.trusted else 'UNVERIFIED' }}">{{ 'Verified' if r.trusted else ('Stopped (disqualified)' if r.banned else 'Not verified') }}</div></div>
            <div><div class="k">Scanner version</div><div class="v">{{ r.ver or 'Unknown' }}</div></div>
            <div><div class="k">Game files</div>
                <div class="v {{ r.game_css }}" title="{{ r.game_digest }}">{{ r.game_text }}</div></div>
            <div><div class="k">Player ID</div><div class="v mono" style="font-size:13px">{{ r.pid }}</div></div>
            <div><div class="k">Scanner fingerprint</div><div class="v mono" style="font-size:13px" title="{{ r.exe or '' }}">{{ (r.exe or '-')[:16] }}</div></div>
        </section>

        {% if r.flags %}
        <section class="card section">
            <div class="card-head"><h2>Server warnings</h2><p class="hint">Problems the server noticed with this player's connection.</p></div>
            <ul class="list">{% for f in r.flags %}<li class="bad">{{ f }}</li>{% endfor %}</ul>
        </section>
        {% endif %}

        {% if r.gaps %}
        <section class="card section">
            <div class="card-head"><h2>Went offline during the match ({{ r.gaps|length }})</h2><p class="hint">Live Guard stopped reporting for a while. Short gaps are usually internet trouble.</p></div>
            <ul class="list">{% for t, d in r.gaps %}<li class="warn">At {{ t|clock }} for {{ d }}</li>{% endfor %}</ul>
        </section>
        {% endif %}

{# scanner warnings are listed under Mods and warnings > Low priority #}
    </div>

    <section class="card section" data-live="mods">
        <div class="card-head"><h2>Mods and warnings</h2>{% if r.scan %}<p class="hint">Scanned at {{ (r.scan.at_ts or r.scan.at)|clock }}</p>{% endif %}</div>
        {% if r.scan or r.warns %}
        <div class="scan-meta">
            <div class="counts">
                <span>{{ r.files|length }} file{{ '' if r.files|length == 1 else 's' }}</span>
                <span class="{{ 'bad' if r.buckets.high else '' }}">{{ r.buckets.high|length }} high priority</span>
                <span class="{{ 'low' if r.n_low else '' }}">{{ r.n_low }} low priority</span>
                <span class="ok">{{ r.buckets.safe|length }} safe</span>
            </div>
            {% if r.scan %}<div class="folder-path" style="flex-basis:100%">Folder: {{ r.scan.folder }}</div>{% endif %}
        </div>
        {% macro item(f, opened) %}
        <details class="item" id="{{ f.key }}" {{ 'open' if opened else '' }}>
            <summary><span class="fname">{{ f.file }}</span><span class="verdict {{ f.vcss }}" title="{{ f.verdict }}">{{ f.vlabel }}</span>{% if f.reasons %}<span class="short {{ 'red' if f.verdict == 'VIOLATION' else 'amber' }}">{{ f.reasons[0][0] }}</span>{% elif f.notes %}<span class="short low">{{ f.notes[0][0] }}</span>{% endif %}</summary>
            <div class="item-body">
                {% for c in f.reasons %}<div class="reason {{ 'red' if f.verdict == 'VIOLATION' else 'amber' }}">{{ c[0] }}{% if c[1] %} &middot; <code>{{ c[1] }}</code>{% endif %}</div>{% endfor %}
                {% for c in f.notes %}<div class="reason low">{{ c[0] }} &middot; {{ c[1] }}</div>{% endfor %}
                {% if f.note and not f.notes %}<div class="reason dim">{{ f.note }}</div>{% endif %}
                <div class="meta">Size {{ f.size_str }}{% if f.sha %} &middot; SHA-256 <code title="{{ f.sha }}">{{ f.sha }}</code>{% endif %}</div>
            </div>
        </details>
        {% endmacro %}
        <details class="bucket high" id="bucket-high" {{ 'open' if r.buckets.high else '' }}>
            <summary><span class="ico" aria-hidden="true">&#x2716;</span>High priority <span class="n">({{ r.buckets.high|length }})</span></summary>
            <div class="items">{% for f in r.buckets.high %}{{ item(f, True) }}{% else %}<div class="none">Nothing here.</div>{% endfor %}</div>
        </details>
        <details class="bucket low" id="bucket-low">
            <summary><span class="ico" aria-hidden="true">&#x26A0;</span>Low priority <span class="n">({{ r.n_low }})</span></summary>
            <div class="items">
                {% for w in r.warns %}<details class="item" id="warn-{{ loop.index }}"><summary><span class="fname">{{ w.split(':')[0]|capitalize }}</span><span class="verdict low">Warning</span></summary>
                    <div class="item-body"><div class="reason low">{{ w }}</div></div></details>{% endfor %}
                {% for f in r.buckets.low %}{{ item(f, False) }}{% endfor %}
                {% if not r.n_low %}<div class="none">Nothing here.</div>{% endif %}
            </div>
        </details>
        <details class="bucket safe" id="bucket-safe">
            <summary><span class="ico" aria-hidden="true">&#x2714;</span>Safe <span class="n">({{ r.buckets.safe|length }})</span></summary>
            <div class="items">{% for f in r.buckets.safe %}{{ item(f, False) }}{% else %}<div class="none">Nothing here.</div>{% endfor %}</div>
        </details>
        {% else %}
        <div class="empty">No scan has arrived yet. The player's scanner is probably still starting.</div>
        {% endif %}
    </section>

    <section class="card section" data-live="history">
        <div class="card-head"><h2>Status history</h2></div>
        {% if r.history %}
        <table class="history"><tbody>
        {% for t, (label, css), raw in r.history %}<tr><td class="t mono">{{ t|clock }}</td><td><span class="pill {{ css }}" title="{{ raw }}">{{ label }}</span></td></tr>{% endfor %}
        </tbody></table>
        {% else %}<div class="empty">Nothing yet.</div>{% endif %}
    </section>
</main>

<script>
""" + HOST_REFRESH_SCRIPT + """
        function copyText(text, button) {
            const done = function () { const t = button.textContent; button.textContent = 'Copied'; setTimeout(function () { button.textContent = t; }, 1500); };
            if (navigator.clipboard && window.isSecureContext) { navigator.clipboard.writeText(text).then(done); return; }
            const area = document.createElement('textarea');
            area.value = text; document.body.appendChild(area); area.select();
            try { document.execCommand('copy'); done(); } finally { area.remove(); }
        }

    let hideClean = false;
    try { hideClean = localStorage.getItem('vg-hide-clean') === '1'; } catch (e) {}
    window.afterRefresh = function () {      // the mods table is refreshed too, so re-apply the filter
        document.body.classList.toggle('hide-clean', hideClean);
        const box = document.getElementById('hide-clean');
        if (box) box.checked = hideClean;
    };
    window.afterRefresh();
    document.addEventListener('change', function (e) {
        if (e.target.id !== 'hide-clean') return;
        hideClean = e.target.checked;
        window.afterRefresh();
        try { localStorage.setItem('vg-hide-clean', hideClean ? '1' : '0'); } catch (e) {}
    });
    setInterval(refresh, 5000);
</script>
</body></html>
"""


app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 1024 * 1024  # reports normally fit well below 1 MiB
auth = VanguardAuth(secret=BUILD_SECRET, previous=BUILD_SECRET_PREVIOUS, previous_until=PREVIOUS_SECRET_UNTIL)


def _locked(fn):
    """One transaction per request across lobby lookup, auth and dashboard updates.
    Always take lobbies_lock before auth.lock. RLock allows the existing helpers to nest.
    Parse request bodies before taking the state lock (slow uploads must not hold it).
    """
    @wraps(fn)
    def wrapped(*args, **kwargs):
        if request.is_json:
            body = request.get_json(silent=True)
            if not isinstance(body, dict):
                return jsonify({"ok": False, "error": "expected a JSON object"}), 400
        elif request.method == "POST" and request.path.startswith("/api/"):
            return jsonify({"ok": False, "error": "expected application/json"}), 415
        elif request.method == "POST":
            request.form              # read form data before acquiring shared state
        with lobbies_lock:
            return fn(*args, **kwargs)
    return wrapped


CSP = ("default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; "
       "font-src https://fonts.gstatic.com; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; "
       "base-uri 'none'; form-action 'self'; object-src 'none'")


@app.after_request
def privacy_headers(response):
    # Capability links must not leak via external fonts, caches or search crawlers.
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Cache-Control"] = "public, max-age=86400" if request.path.startswith("/assets/") else "no-store"
    response.headers["Content-Security-Policy"] = CSP
    if request.path not in ("/", "/robots.txt") and not request.path.startswith("/assets/"):
        response.headers["X-Robots-Tag"] = "noindex, nofollow"     # lobbies, reports, API: never in search
    response.headers["Strict-Transport-Security"] = "max-age=31536000"   # browsers ignore it on plain http
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=(), payment=()"
    response.headers["Cross-Origin-Opener-Policy"] = "same-origin"
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    return response


def pid_of(ip):
    """Opaque, per-server player identifier; no reversible global IP index to grow forever."""
    return hmac.new(auth.secret, ip.encode(), hashlib.sha256).hexdigest()[:16]


def addr_key():
    """Keyed hash of the caller's internet address, for rate limits and per-connection caps."""
    return pid_of("addr|" + get_client_ip())


def ip_of(pid, lob):
    if not _hex(pid, 16):
        return None
    return next((ip for ip in set(lob["reports"]) | set(lob["flagged"]) | set(lob["players"])
                 if hmac.compare_digest(pid_of(ip), str(pid))), None)


def _same_origin():
    """Refuse form/fetch posts sent from other websites.
    Modern browsers say where a request comes from in Sec-Fetch-Site; that is the reliable signal.
    (Origin is not: with this site's no-referrer policy, browsers send "Origin: null" even for the
    site's own forms.) Requests with neither header (the scanner, scripts) are left to the other checks."""
    site = request.headers.get("Sec-Fetch-Site")
    if site:
        return site in ("same-origin", "none")
    origin = (request.headers.get("Origin") or "").rstrip("/")
    if not origin or origin == "null":
        return True
    allowed = {request.host_url.rstrip("/"), TOURNAMENT_URL.rstrip("/"), "https://" + request.host, "http://" + request.host}
    return origin in allowed


@app.before_request
def _refuse_cross_site_posts():
    if request.method == "POST" and request.path.startswith("/lobby/") and not _same_origin():
        abort(403)


def get_client_ip():
    # Accept Cloudflare's header only when explicitly enabled AND the origin peer is
    # local cloudflared. Bind the server to loopback so clients cannot bypass the tunnel.
    peer = request.remote_addr or "127.0.0.1"
    try:
        if TRUST_CLOUDFLARE and ipaddress.ip_address(peer).is_loopback:
            return str(ipaddress.ip_address(request.headers.get("CF-Connecting-IP", peer)))
    except ValueError:
        pass
    return peer


def human_size(n):
    try:
        n = float(n)
    except Exception:
        return "-"
    for u in ("B", "KB", "MB", "GB"):
        if n < 1024 or u == "GB":
            return f"{n:.0f} {u}" if u == "B" else f"{n:.1f} {u}"
        n /= 1024


def status_css(status):
    if "DISQUALIFIED" in status:
        return "flagged"
    if "UNVERIFIED" in status or "STALLED" in status or "STOPPED" in status or "full" in status:
        return "warning"
    if "GUARD ACTIVE" in status:
        return "active"
    return "idle"


FLAG_WORDS = {
    "no_liveness_proof": "scanner stopped proving it is running", "scanner_not_advancing": "scanner stopped working",
    "scanner_stale": "scanner answers are late", "scanner_suspended": "scanner was paused",
    "missing_manifest": "no mod list received", "manifest_changed": "mod files changed during the match",
    "clock_skew": "PC clock is out of sync", "unknown_client_binary": "unknown scanner build",
    "unknown_code_fingerprint": "scanner code was changed", "placeholder_rules": "developer build without the real detection rules", "guard_not_active": "Live Guard is not running",
    "bad_mac": "forged messages", "replay_or_desync": "repeated or out-of-order messages",
    "stalled": "scanner froze", "debugger": "debugger attached", "pytrace": "scanner is being traced",
    "threadtrace": "scanner is being traced", "hb_restarted": "heartbeat restarted", "clock": "PC clock changed",
}


def _duration(seconds):
    seconds = int(seconds)
    if seconds < 60:
        return f"{seconds}s"
    if seconds < 3600:
        return f"{seconds // 60}m {seconds % 60:02d}s"
    return f"{seconds // 3600}h {(seconds % 3600) // 60:02d}m"


def game_file_check(lob):
    """Compare the official game files between the players of one lobby.
    -> {player key: (css, text)}. A player whose files differ from a clear majority is marked;
    if there is no clear majority, everyone who differs is marked and the host decides."""
    digests = {k: r["game"]["digest"] for k, r in lob["reports"].items()
               if (r.get("game") or {}).get("state") == "done" and r["game"].get("digest")}
    out = {}
    for k, r in lob["reports"].items():
        state = (r.get("game") or {}).get("state")
        if state == "checking":
            out[k] = ("busy", "Checking")
        elif state in ("missing", "error"):
            out[k] = ("warn", "Could not be checked")
    if not digests:
        return out
    counts = {}
    for d in digests.values():
        counts[d] = counts.get(d, 0) + 1
    top, top_n = max(counts.items(), key=lambda kv: kv[1])
    clear_majority = top_n * 2 > len(digests)
    for k, d in digests.items():
        if len(digests) == 1:
            out[k] = ("idle", "No other players to compare with yet")
        elif len(counts) == 1:
            out[k] = ("ok", f"Same as the other {len(digests) - 1} player{'s' if len(digests) > 2 else ''}")
        elif clear_majority and d == top:
            out[k] = ("ok", f"Same as {top_n - 1} other player{'s' if top_n > 2 else ''}")
        elif clear_majority:
            out[k] = ("warn", "Different from most players")
        else:
            out[k] = ("warn", "Different from other players")
    return out


def _sentence(text):
    text = (text or "").strip()
    return text[:1].upper() + text[1:].lower() if text else ""


def friendly_status(status):
    """(label, note, css) in plain words for a raw protocol status such as 'GUARD ACTIVE (CLEAR)'.
    The raw status stays the source of truth; pages show it as a tooltip."""
    raw = (status or "").strip()
    head, _, rest = raw.partition("(")
    head, inner = head.strip().rstrip(".").upper(), rest.rsplit(")", 1)[0].strip()
    if head == "DISQUALIFIED":
        return "Disqualified", _sentence(inner), "bad"
    if head == "UNVERIFIED":
        words = [FLAG_WORDS.get(f.strip(), f.strip().replace("_", " ")) for f in inner.split(",") if f.strip()]
        text = ", ".join(words)
        return "Unverified", text[:1].upper() + text[1:], "warn"
    if head == "GUARD ACTIVE":
        return "Protected", "" if inner.upper() in ("", "CLEAR") else _sentence(inner), "ok"
    if head == "GUARD STOPPED":
        return "Stopped", "Live Guard was turned off", "warn"
    if head.startswith("INITIALIZING"):
        return "Starting", "Checking mods", "busy"
    if head == "ONLINE":
        return "Online", "Live Guard not started yet", "idle"
    if head == "DISCONNECTED":
        return "Disconnected", "", "off"
    if head == "NOT CONNECTED":
        return "Not connected", "", "off"
    if head == "LOST CONTACT":
        return "Lost contact", "Stopped reporting in the middle of Live Guard", "warn"
    if head == "RECONNECTED":
        secs = int(re.sub(r"\D", "", inner) or 0)
        return "Back online", f"Was offline for {_duration(secs)}", "idle"
    if "STALLED" in head:
        return "Stalled", _sentence(inner), "warn"
    return _sentence(raw) or "Unknown", "", "idle"


ROW_ORDER = {"bad": 0, "warn": 1, "busy": 2, "idle": 3, "ok": 4, "off": 5}


def _lobby_rows_sorted(lob):
    rows = []
    game = game_file_check(lob)
    for row in _lobby_display_rows(lob).values():
        row["label"], row["note"], row["css"] = friendly_status(row["status"])
        key = row.get("key")
        g_css, g_text = game.get(key, (None, ""))
        if g_css == "warn" and g_text.startswith("Different") and row["css"] in ("ok", "idle", "busy"):
            row["label"], row["css"], row["note"] = "Needs a look", "warn", f"Game files: {g_text.lower()}"
        gaps = (lob["reports"].get(key) or {}).get("gaps") if key else None
        if gaps and row["css"] in ("ok", "warn") and not row["note"]:
            total = sum(g for _, g in gaps)
            row["note"] = f"Went offline {len(gaps)}\u00d7 during the match ({_duration(total)} in total)"
        if row["css"] == "off" and not row["pid"]:
            row["roster_only"] = True
        rows.append(row)
    rows.sort(key=lambda r: (ROW_ORDER.get(r["css"], 3), r.get("roster_only", False), r["name"].lower()))
    counts = {"ok": sum(r["css"] == "ok" for r in rows), "bad": sum(r["css"] == "bad" for r in rows)}
    counts["other"] = len(rows) - counts["ok"] - counts["bad"]
    return rows, counts


def _lobby_display_rows(lob):
    current_time = time.time()
    _reap_stale_players(lob)
    display_data = {}
    for ip in set(lob["players"]) | set(lob["flagged"]):
        if ip in lob["flagged"]:
            flag_info = lob["flagged"][ip]
            display_data[ip] = {
                "name": flag_info["name"], "status": f"DISQUALIFIED ({flag_info['reason']})",
                "timer": flag_info.get("timer", "00:00:00"),
                "last_seen_str": "Caught at", "seen_ts": flag_info["flagged_at"],
                "css": "flagged", "is_permanent": True, "pid": pid_of(ip), "key": ip,
            }
            continue
        data = lob["players"].get(ip)
        if not data:
            continue
        time_diff = current_time - data["last_seen"]
        status, css = data["status"], status_css(data["status"])
        seen = f"{int(time_diff)}s ago" if time_diff < 120 else f"{_duration(time_diff)} ago"
        if not _player_is_connected(data, current_time):
            status, css = "DISCONNECTED", "offline"
            if data.get("guarded"):
                status = "LOST CONTACT"
                seen = "Since"
        display_data[ip] = {"name": data["name"], "status": status, "timer": data["timer"],
                            "last_seen_str": seen, "css": css, "key": ip,
                            "seen_ts": data["last_seen"] if seen == "Since" else None,
                            "is_permanent": False, "pid": pid_of(ip)}
    present = {row["name"].strip().lower() for row in display_data.values()}
    for tag in lob.get("roster", []):
        if tag.lower() not in present:
            display_data["r:" + tag.lower()] = {"name": tag, "status": "NOT CONNECTED", "timer": "--:--:--",
                                                "last_seen_str": "On the roster", "css": "offline",
                                                "is_permanent": False, "pid": ""}
    return display_data


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------
# Where players get the scanner: a link you set (Discord, GitHub release...) or an exe next to server.py.
DOWNLOAD_URL = os.environ.get("VANGUARD_DOWNLOAD_URL", "").strip()
DOWNLOAD_SHA256 = os.environ.get("VANGUARD_DOWNLOAD_SHA256", "").strip().lower()   # only needed with DOWNLOAD_URL
DONATE_URL = os.environ.get("VANGUARD_DONATE_URL", "https://ko-fi.com/astro0real").strip()
# Real MHUR cheat mods the scanner was tested on (tests/test_hardening.py RealSampleTests: all caught).
CHEATS_TESTED = int(os.environ.get("VANGUARD_CHEATS_TESTED", "35"))
LOBBIES_PER_ADDRESS = int(os.environ.get("VANGUARD_LOBBIES_PER_ADDRESS", "1"))
_HERE = os.path.dirname(os.path.abspath(__file__))
CLIENT_EXE_CANDIDATES = [p for p in (os.environ.get("VANGUARD_CLIENT_FILE"),
                                     os.path.join(_HERE, "MHUR_Scanner.exe"),
                                     os.path.join(_HERE, "dist", "MHUR_Scanner.exe")) if p]


def _client_exe():
    return next((p for p in CLIENT_EXE_CANDIDATES if os.path.isfile(p)), None)


# A download can be paused without a redeploy: VANGUARD_DOWNLOAD_OFF in the environment, or a file
# named "downloads-paused" next to server.py. Pausing hides the Download button and makes /download
# show a short "update on the way" page. Hosting lobbies is unaffected. A new-scanner release clears
# the pause automatically (see deploy/release-update.sh).
DOWNLOAD_PAUSED_FILE = os.path.join(_HERE, "downloads-paused")
_DOWNLOAD_ENV_OFF = os.environ.get("VANGUARD_DOWNLOAD_OFF", "").strip().lower() in ("1", "true", "yes", "on")
_paused_cache = {"at": 0.0, "val": False}


def downloads_paused():
    if _DOWNLOAD_ENV_OFF:
        return True
    now = time.monotonic()
    if now - _paused_cache["at"] > 2:                 # cheap: check the flag file at most every 2s
        _paused_cache.update(at=now, val=os.path.isfile(DOWNLOAD_PAUSED_FILE))
    return _paused_cache["val"]


def _download_target():
    if downloads_paused():
        return None
    if DOWNLOAD_URL.startswith("https://"):
        return "url"
    if _client_exe():
        return "file"
    return None


_download_info_cache = {}


def download_info():
    """Size and SHA-256 of the scanner offered for download, shown on the home page so players can
    check that the file they got is the real one. Cached until the file changes."""
    target = _download_target()
    if target == "url":
        sha = DOWNLOAD_SHA256 if re.fullmatch(r"[0-9a-f]{64}", DOWNLOAD_SHA256 or "") else ""
        return {"size": "", "sha256": sha}
    if target != "file":
        return None
    path = _client_exe()
    try:
        st = os.stat(path)
    except OSError:
        return None
    key = (path, st.st_size, st.st_mtime_ns)
    if _download_info_cache.get("key") != key:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                h.update(chunk)
        _download_info_cache.update(key=key, info={"size": f"{st.st_size / 1048576:.0f} MB", "sha256": h.hexdigest()})
    return _download_info_cache["info"]


def _landing_context(**extra):
    with lobbies_lock:
        _reap_idle_lobbies_locked()
        count = len(lobbies)
    ctx = dict(count=count, max_lobbies=MAX_LOBBIES, full=count >= MAX_LOBBIES, error=None,
               has_download=_download_target() is not None, download=download_info(), shots=_shots(),
               download_paused=downloads_paused(),
               donate_url=DONATE_URL if DONATE_URL.startswith("https://") else "", cheats_tested=CHEATS_TESTED)
    ctx.update(extra)
    return ctx


ASSETS_DIR = os.path.join(_HERE, "assets")
ASSET_TYPES = {".webp": "image/webp", ".png": "image/png"}


def _asset_path(name):
    ext = os.path.splitext(name)[1].lower()
    if ext not in ASSET_TYPES or not re.fullmatch(r"[a-z0-9-]{1,40}\.[a-z]{3,4}", name):
        return None
    path = os.path.join(ASSETS_DIR, name)
    return path if os.path.isfile(path) else None


@app.route("/assets/<name>")
def asset(name):
    path = _asset_path(name)
    if not path:
        abort(404)
    return send_file(path, mimetype=ASSET_TYPES[os.path.splitext(name)[1].lower()], max_age=86400)


DOWNLOAD_PAUSED_TEMPLATE = """<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>Download paused | Vanguard</title>
<style>
  body { margin:0; min-height:100vh; display:flex; align-items:center; justify-content:center;
         background:#0F1014; color:#EDEEF0; font:400 16px/1.6 'Segoe UI',system-ui,sans-serif; padding:24px; }
  .box { max-width:460px; text-align:center; }
  h1 { font-size:22px; margin:0 0 12px; }
  p { color:#A1A4AD; margin:0 0 10px; }
  a { color:#38BDF8; }
</style></head>
<body><div class="box">
  <h1>The download is paused for an update</h1>
  <p>A new version of Vanguard is on the way. The download will be back shortly.</p>
  <p>Hosting and joining lobbies still work as normal.</p>
  <p><a href="https://{{ site }}">Back to {{ site }}</a></p>
</div></body></html>"""


@app.route("/download")
def download():
    target = _download_target()
    if target == "url":
        return redirect(DOWNLOAD_URL)
    if target == "file":
        return send_file(_client_exe(), as_attachment=True, download_name="MHUR_Scanner.exe",
                         mimetype="application/vnd.microsoft.portable-executable", max_age=0)
    if downloads_paused():
        return render_template_string(DOWNLOAD_PAUSED_TEMPLATE, site=TOURNAMENT_URL.split("://", 1)[-1].rstrip("/")), 503
    abort(404)


def _shots():
    return {"scanner": bool(_asset_path("scanner.webp")), "dashboard": bool(_asset_path("dashboard.webp"))}


@app.route("/", methods=["GET"])
@_locked
def landing():
    return render_template_string(LANDING_TEMPLATE, **_landing_context())


@app.route("/robots.txt")
def robots():
    return ("User-agent: *\nAllow: /$\nDisallow: /lobby/\nDisallow: /api/\nDisallow: /download\n",
            200, {"Content-Type": "text/plain; charset=utf-8"})


@app.route("/lobby/create", methods=["POST"])
@_locked
def create_lobby():
    if not _same_origin():
        abort(403)
    name = (request.form.get("name") or "").strip()
    owner = pid_of("host|" + get_client_ip())          # keyed hash: the address itself is never stored
    if CREATE_LIMIT.blocked(owner):
        return render_template_string(LANDING_TEMPLATE, **_landing_context(
            error="You've created several lobbies in the last hour. Wait a while, or use the lobby you already have.")), 429
    with lobbies_lock:
        _reap_idle_lobbies_locked()
        mine = sum(1 for l in lobbies.values() if l.get("owner") == owner)
        if LOBBIES_PER_ADDRESS and mine >= LOBBIES_PER_ADDRESS:
            return render_template_string(LANDING_TEMPLATE, **_landing_context(
                error="You already have a lobby open. Use its dashboard link, or end it first. "
                      "A lobby with no dashboard open closes by itself after five minutes.")), 429
        lob = new_lobby(name)
        if lob is not None:
            lob["owner"] = owner
            CREATE_LIMIT.add(owner)
    if lob is None:
        return render_template_string(LANDING_TEMPLATE, **_landing_context(
            full=True, error=f"All {MAX_LOBBIES} lobbies are in use. Host one as soon as a lobby ends.")), 409
    return redirect(f"/lobby/{lob['id']}")


@app.route("/lobby/<lobby_id>")
@_locked
def lobby_view(lobby_id):
    lob = get_lobby(lobby_id)
    if lob is None:
        return render_template_string(GONE_TEMPLATE), 404
    if request.method == "GET":
        lob["host_seen"] = time.monotonic()
    rows, counts = _lobby_rows_sorted(lob)
    site = TOURNAMENT_URL.rstrip("/")
    return render_template_string(LOBBY_TEMPLATE, lobby=lob, lobby_id=lobby_id, players=rows, counts=counts,
                                  dashboard_url=f"{site}/lobby/{lob['id']}",
                                  dashboard_masked=f"{site.split('://', 1)[-1]}/lobby/" + "\u2022" * 12,
                                  roster_text="\n".join(lob.get("roster", [])), roster_count=len(lob.get("roster", [])),
                                  player_count=_live_count(lob), max_players=MAX_LOBBY_PLAYERS,
                                  notice=lobby_notice(lob))


@app.route("/lobby/<lobby_id>/presence", methods=["POST"])
@_locked
def host_presence(lobby_id):
    if not _same_origin():
        abort(403)
    lob = get_lobby(lobby_id)
    if lob is None:
        return "", 404
    lob["host_seen"] = time.monotonic()
    return "", 204


def clock(value):
    """<time> in the viewer's own clock for epoch seconds (strings from older records stay as they are)."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        return Markup(f'<time data-ts="{int(value)}">{time.strftime("%H:%M:%S", time.gmtime(value))} UTC</time>')
    return value if value not in (None, "") else "-"


app.jinja_env.filters["clock"] = clock

VERDICT_WORDS = {"VIOLATION": ("Not allowed", "bad"), "CLEAN": ("Clean", "ok"), "TRUSTED": ("Pre-approved", "busy"),
                 "REVIEW": ("Review", "warn"), "ERROR": ("Unreadable", "warn"), "NOT SCANNED": ("Game file", "idle")}


@app.route("/lobby/<lobby_id>/player/<pid>")
@_locked
def player_detail(lobby_id, pid):
    lob = get_lobby(lobby_id)
    if lob is None:
        return render_template_string(GONE_TEMPLATE), 404
    ip = ip_of(pid, lob)
    # Resolve opaque player IDs only against this lobby's own records.
    if ip is None or (ip not in lob["reports"] and ip not in lob["flagged"] and ip not in lob["players"]):
        abort(404)
    if request.method == "GET":
        lob["host_seen"] = time.monotonic()
    rep = lob["reports"].get(ip, {})
    live = lob["players"].get(ip, {})
    ban = lob["flagged"].get(ip)
    scan = rep.get("scan")
    files, n_bad, n_review = [], 0, 0
    if scan:
        order = {"VIOLATION": 0, "REVIEW": 1, "ERROR": 2, "CLEAN": 4, "TRUSTED": 3}
        for f in sorted(scan.get("files", []), key=lambda x: (order.get(x.get("verdict"), 4), x.get("file", ""))):
            f = dict(f)
            f["size_str"] = human_size(f.get("size", 0))
            f["vlabel"], f["vcss"] = VERDICT_WORDS.get(f.get("verdict"), (_sentence(f.get("verdict")) or "Unknown", "idle"))
            f["key"] = "m" + hashlib.sha1(f.get("file", "").encode("utf-8", "replace")).hexdigest()[:12]
            f.setdefault("notes", [])
            if f.get("verdict") == "CLEAN" and f["notes"]:
                f["vlabel"], f["vcss"] = "Note", "low"
            files.append(f)
            n_bad += f.get("verdict") == "VIOLATION"
            n_review += f.get("verdict") in ("REVIEW", "ERROR")
    status = (f"DISQUALIFIED ({ban['reason']})" if ban else rep.get("status") or live.get("status") or "UNKNOWN")
    stale = time.time() - live.get("last_seen", 0) > HB_DEADLINE
    if not ban and live.get("guarded") and stale:
        status = "LOST CONTACT"
    game = rep.get("game") or {}
    game_css, game_text = game_file_check(lob).get(ip, ("idle", "Not checked yet"))
    r = {
        "name": (ban or rep or live or {}).get("name", "Unknown"),
        "pid": pid, "banned": ban, "status": status, "css": status_css(status),
        "timer": (ban or {}).get("timer") or rep.get("timer") or live.get("timer") or "00:00:00",
        "updated": rep.get("updated", "-"), "ver": rep.get("ver"), "exe": rep.get("exe"),
        "trusted": rep.get("trusted", False) and not stale and not ban and live.get("status", "").startswith("GUARD ACTIVE"),
        "viol": rep.get("viol"), "flags": rep.get("flags", []), "warns": rep.get("warns", []),
        "scan": scan, "files": files, "n_bad": n_bad, "n_review": n_review, "n_clean": len(files) - n_bad - n_review,
        "history": [(t, (lambda l, n, c: (l + (" \u00b7 " + n if n else ""), c))(*friendly_status(s)), s)
                    for t, s in rep.get("history", [])[::-1]],
        "game_css": game_css, "game_text": game_text, "game_digest": game.get("digest", ""),
        "gaps": [(t, _duration(g)) for t, g in rep.get("gaps", [])],
    }
    # the same three groups the player sees in the scanner
    r["buckets"] = {
        "high": [f for f in files if f.get("verdict") in ("VIOLATION", "REVIEW", "ERROR")],
        "low": [f for f in files if f.get("verdict") == "CLEAN" and f.get("notes")],
        "safe": [f for f in files if f.get("verdict") not in ("VIOLATION", "REVIEW", "ERROR")
                 and not (f.get("verdict") == "CLEAN" and f.get("notes"))],
    }
    r["n_low"] = len(r["buckets"]["low"]) + len(r["warns"])
    r["label"], r["note"], r["css"] = friendly_status(status)
    if ban:
        r["ban_reason"] = _sentence(ban.get("reason"))
    if r["viol"]:
        r["viol_reason"] = _sentence(r["viol"].get("reason"))
    return render_template_string(DETAIL_TEMPLATE, r=r, lobby_id=lobby_id)


@app.route("/lobby/<lobby_id>/unban", methods=["POST"])
@_locked
def unban(lobby_id):
    lob = get_lobby(lobby_id)
    if lob is None:
        abort(404)
    data = request.json or {}
    target_ip = ip_of(data.get("pid", ""), lob)
    if target_ip and target_ip in lob["flagged"]:
        del lob["flagged"][target_ip]
        lob["players"].pop(target_ip, None)
        lob["host_seen"] = lob["activity_seen"] = time.monotonic()
    return jsonify({"status": "unbanned"}), 200


@app.route("/lobby/<lobby_id>/ban", methods=["POST"])
@_locked
def host_ban(lobby_id):
    lob = get_lobby(lobby_id)
    if lob is None:
        abort(404)
    key = ip_of((request.json or {}).get("pid", ""), lob)
    if key is None or key in lob["flagged"]:
        return jsonify({"status": "unchanged"}), 200
    info = lob["players"].pop(key, None) or lob["reports"].get(key, {})
    name = str(info.get("name", "Unknown"))
    now_str = time.time()
    lob["flagged"][key] = {"name": name, "tag": name.strip().lower(), "reason": "BANNED BY HOST",
                           "timer": info.get("timer", "00:00:00"), "flagged_at": now_str}
    rep = lob["reports"].setdefault(key, {"history": [], "name": name})
    rep["history"].append([now_str, "DISQUALIFIED (BANNED BY HOST)"])
    del rep["history"][:-60]
    auth.drop_name(lobby_id, name)
    lob["host_seen"] = lob["activity_seen"] = time.monotonic()
    return jsonify({"status": "banned"}), 200


@app.route("/lobby/<lobby_id>/roster", methods=["POST"])
@_locked
def set_roster(lobby_id):
    lob = get_lobby(lobby_id)
    if lob is None:
        abort(404)
    tags = (request.json or {}).get("tags", "")
    if not isinstance(tags, str) or len(tags) > 8192:
        return jsonify({"ok": False, "error": "bad roster"}), 400
    roster = _parse_roster(tags)
    if roster != lob["roster"]:
        lob["roster"] = roster
        lob["host_seen"] = lob["activity_seen"] = time.monotonic()
    return jsonify({"ok": True, "count": len(lob["roster"])}), 200


@app.route("/lobby/<lobby_id>/close", methods=["POST"])
@_locked
def end_lobby(lobby_id):
    close_lobby(lobby_id)
    return jsonify({"status": "closed"}), 200


@app.route("/api/session", methods=["POST"])
@_locked
def open_session():
    body = request.json or {}
    if not _valid_start(body):
        return jsonify({"ok": False, "error": "bad request"}), 400
    addr = addr_key()
    if FAILED_JOIN_LIMIT.blocked(addr):
        return jsonify({"ok": False, "error": "too many wrong lobby codes from this connection. Wait 10 minutes"}), 429
    if not JOIN_LIMIT.hit(addr):
        return jsonify({"ok": False, "error": "too many connection attempts from this connection. Wait a few minutes"}), 429
    # The signature is checked before the code is looked up: without a real build nobody can
    # find out which lobby codes exist.
    if auth.signing_secret(body) is None:
        FAILED_JOIN_LIMIT.add(addr)
        return jsonify({"ok": False, "error": OUTDATED_BUILD_ERROR}), 403
    lob = find_lobby_by_join_code(body["code"])
    if lob is None:
        FAILED_JOIN_LIMIT.add(addr)
        return jsonify({"ok": False, "error": "invalid or expired lobby code"}), 404
    _reap_stale_players(lob)
    roster = {t.lower() for t in lob.get("roster", [])}
    if roster and body["name"].lower() not in roster:
        return jsonify({"ok": False, "error": "this tag is not on the lobby roster; ask your host to add it"}), 403
    pkey = _pkey((body.get("dev") or "").lower(), get_client_ip())
    if _lobby_is_full(lob, pkey):
        return jsonify({"ok": False, "error": "lobby is full"}), 403
    if _address_is_full(lob, pkey, addr):
        return jsonify({"ok": False, "error": f"this lobby already has {PLAYERS_PER_ADDRESS} players from your "
                                              f"internet connection, the most allowed"}), 403
    if pkey not in lob["reports"] and len(lob["reports"]) >= MAX_LOBBY_RECORDS:
        return jsonify({"ok": False, "error": "lobby participant limit reached; create a new lobby"}), 403
    code, resp = auth.start_session(body, lob["id"], get_client_ip())
    if code == 200:
        lob["activity_seen"] = time.monotonic()
    return jsonify(resp), code


@app.route("/api/ping", methods=["POST"])
@_locked
def ping():
    data = request.json or {}
    if "sid" not in data:
        return jsonify({"status": "upgrade required", "error": "this server requires a lobby code (update MHUR Scanner)"}), 403

    if not _valid_heartbeat(data):
        return jsonify({"ok": False, "error": "bad heartbeat"}), 400
    lob = get_lobby(auth.lobby_of(data["sid"]))
    # participant key: the PC (device id bound into the signed session) when known, else the address
    client_ip = _pkey(auth.device_of(data["sid"]), get_client_ip())
    if lob is not None and not auth.is_retry(data):
        _reap_stale_players(lob)
        if client_ip not in lob["reports"] and len(lob["reports"]) >= MAX_LOBBY_RECORDS:
            return jsonify({"ok": False, "error": "lobby participant limit reached"}), 403
        if not _ban_key(lob, client_ip, str(data.get("name", ""))) and _lobby_is_full(lob, client_ip):
            return jsonify({"ok": False, "error": "lobby full"}), 403
        if _address_is_full(lob, client_ip, addr_key()):
            return jsonify({"ok": False, "error": "too many players from this internet connection"}), 403

    code, resp = auth.heartbeat(data)
    if code != 200:
        return jsonify(resp), code              # forged / replayed / desynced -> nothing is trusted or recorded
    duplicate = resp.pop("_duplicate", False)
    reply = dict(resp, status="success")
    if duplicate:
        return jsonify(auth.http_reply(data["sid"]) or reply), 200

    if lob is None:
        return jsonify(reply), 200               # host ended this lobby meanwhile; ack the heartbeat, record nothing

    player_name = str(data.get("name", "Unknown")).strip()[:64]
    status = str(data.get("status", "IDLE"))[:200]
    timer = str(data.get("timer", "00:00:00"))[:16]

    if _ban_key(lob, client_ip, player_name):
        reply["status"] = "blacklisted"
        auth.http_reply(data["sid"], reply)
        return jsonify(reply), 200

    lob["activity_seen"] = time.monotonic()
    is_cheat = any(keyword in status for keyword in ["DISQUALIFIED", "TAMPERING", "ILLEGAL"])
    if "GUARD ACTIVE" in status and (data.get("state") != "ACTIVE" or not reply.get("trusted", False)):
        status = "UNVERIFIED (" + ", ".join(reply.get("flags") or ["guard_not_active"]) + ")"
        reply["trusted"] = False

    now_str = time.time()             # shown in each viewer's own clock (see clock())
    rep = lob["reports"].setdefault(client_ip, {"history": []})
    prev = lob["players"].get(client_ip)
    if prev and prev.get("guarded") and time.time() - prev["last_seen"] > HB_DEADLINE:
        # back after going quiet in the middle of a guarded match: keep a record for the host
        gap = int(time.time() - prev["last_seen"])
        lost_at = prev["last_seen"]
        rep.setdefault("gaps", []).append([lost_at, gap])
        del rep["gaps"][:-20]
        rep["history"] += [[lost_at, "LOST CONTACT"], [now_str, f"RECONNECTED ({gap}s offline)"]]
        del rep["history"][:-60]
    if rep.get("status") != status:
        rep["history"].append([now_str, status])
        del rep["history"][:-60]
    rep.update(name=player_name, status=status, timer=timer, updated=now_str,
               trusted=bool(reply.get("trusted", False)), flags=reply.get("flags", []))
    rep["ver"], rep["exe"] = str(data.get("ver", ""))[:16], str(data.get("exe", ""))[:64]
    if isinstance(data.get("warns"), list):
        rep["warns"] = [str(w)[:200] for w in data["warns"][:30]]
    if isinstance(data.get("viol"), dict):
        rep["viol"] = {"reason": str(data["viol"].get("reason", ""))[:100], "detail": str(data["viol"].get("detail", ""))[:600]}
    sc = data.get("scan")
    if isinstance(sc, dict) and isinstance(sc.get("files"), list):
        rep["scan"] = _clean_scan(sc)
    game = data.get("game")
    if isinstance(game, dict):
        rep["game"] = {"state": game["state"], "digest": game.get("digest", ""),
                       "files": [[str(n)[:64], int(s), str(d)] for n, s, d in game.get("files", [])]}

    if is_cheat:
        lob["flagged"][client_ip] = {"name": player_name, "tag": player_name.lower(), "reason": "ILLEGAL MOD / TAMPERING",
                                     "timer": timer, "flagged_at": now_str}
        lob["players"].pop(client_ip, None)
        reply["status"] = "flagged"
        auth.http_reply(data["sid"], reply)
        return jsonify(reply), 200

    lob["players"][client_ip] = {"name": player_name, "status": status, "timer": timer, "last_seen": time.time(),
                                 "guarded": data.get("state") == "ACTIVE", "addr": addr_key()}
    _note_crowd(lob)
    auth.http_reply(data["sid"], reply)
    return jsonify(reply), 200


def auto_setup():
    if os.name != "nt":
        print("[*] Not on Windows - skipping the local cloudflared tunnel (expected on a cloud server; "
              "put this server behind your cloud provider's own HTTPS/domain instead).")
        return
    script_dir = os.path.dirname(os.path.abspath(__file__))
    cloudflared_bin = os.path.join(script_dir, "cloudflared.exe")

    if not os.path.exists(cloudflared_bin):
        cloudflared_bin = shutil.which("cloudflared")
        if not cloudflared_bin:
            print(f"\n[-] cloudflared.exe not found next to the server or on PATH.\n    (fine to ignore on a cloud server)")
            return
    if not CF_TOKEN:
        print("\n[-] Set CF_TOKEN in the environment to start the local Cloudflare tunnel.")
        return

    print("\n[*] Starting Permanent Cloudflare Tunnel...")
    subprocess.Popen([cloudflared_bin, "tunnel", "--no-autoupdate", "run", "--token", CF_TOKEN],
                     creationflags=subprocess.CREATE_NO_WINDOW)
    time.sleep(10)
    print(f"[*] Opening your Live Monitor: {TOURNAMENT_URL}")
    webbrowser.open(TOURNAMENT_URL)


if __name__ == "__main__":
    # Windows/local production runner. Oracle uses gunicorn.conf.py + systemd.
    from waitress import serve
    print("\nVanguard server: http://127.0.0.1:" + os.environ.get("PORT", "5000"), flush=True)
    print("Keep this window open while hosting. Press Ctrl+C to stop.\n", flush=True)
    threading.Thread(target=auto_setup, daemon=True).start()
    serve(app, host="127.0.0.1", port=int(os.environ.get("PORT", "5000")), threads=4,
          max_request_body_size=1024 * 1024, channel_timeout=30, connection_limit=100,
          clear_untrusted_proxy_headers=False)
