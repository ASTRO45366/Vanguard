"""Placeholder detection rules for the public repository.

The real rules (vanguard_rules.py) are private: publishing them would tell cheaters
exactly what Vanguard looks for and what it skips. This file has the same names with
harmless example values, so the code runs and the tests pass. A scanner running these
rules detects nothing real and reports itself to the host as a developer build.

To make a real build, create vanguard_rules.py with the same names and your own values.
build_client.py refuses to build a release without it.
"""
import re

EDITION = "example"

NAME_FLAGS = ("example-flagged-name",)
DRIVER_SCAN_EVERY = 10
REHASH_EVERY = 5
DELETED_SCAN_MAX = 64 * 1024 * 1024
ENABLE_USN_JOURNAL = False

# Path fragments (ASCII) a pak may not ship, and byte strings (non-ASCII) its data may not contain.
SUSPICIOUS_INTERNAL_PATHS = [b"example/stat_table", "例".encode("utf-8")]
DEEP_SCAN_PATHS = list(SUSPICIOUS_INTERNAL_PATHS)
CRITICAL_INTERNAL_PATHS = {b"example/stat_table"}

# name fragment -> ("hard" | "review", label)
CHEAT_TOOL_FRAGMENTS = {"examplecheattool": ("hard", "Example cheat tool"),
                        "exampledebugger": ("review", "Example debugger")}
CHEAT_TOOL_EXACT = {"exct": ("hard", "Example short-named tool")}
CHEAT_DRIVERS = {"exampledriver.sys": ("hard", "Example cheat driver")}

TITLE_IGNORE_OWNERS = {"examplebrowser"}
FORBIDDEN_HOOKS = [b"ExampleHookLibrary"]
PROCESS_HOOK_COMBO = (b"ExampleHookLibrary", b"ExampleOverlayLibrary")
FORBIDDEN_HASHES = set()
ALLOWED_MODULE_HASHES = set()
TRUSTED_UTILITY_PAKS = {}

SYSTEM_SKIP_DIRS = ("example-system-folder",)
HIDDEN_PAK_SUFFIXES = (".example-hidden",)
TOOL_FILE_EXTS = (".exe",)
GAME_MARKERS = (b"examplegame",)
MHUR_PATH_MARKERS = ("examplegame",)
SYSTEM_BINARIES = {"example-system.exe"}
PROCESS_ALLOWLIST = set()
OVERLAY_ALLOWLIST = {"exampleoverlay"}
PROXY_DLL_NAMES = {"example-proxy.dll"}
SUSPECT_DIR_MARKERS = ("\\example-suspect-folder\\",)

BP_RE = re.compile(r"example/blueprint/")
ROLLSLOT_RE = re.compile(r"example/skill/")
ANIM_ATTACK_RE = re.compile(r"example/animation/")
SYSTEM_BP_RE = re.compile(r"example/system/")
COSMETIC_RE = re.compile(r"/example-cosmetic/")

OVERLAY_MODULE_ALLOWLIST = {"exampleoverlayhook.dll"}
TRUSTED_PUBLISHER_FRAGMENTS = ("example publisher",)

REASON_DETAILS = {
    "blueprint": "gameplay blueprint shipped in pak",
    "skill": "skill blueprint shipped in pak",
    "animation": "attack animation shipped in pak",
    "system": "core gameplay class shipped in pak - host review required",
}

EVIDENCE_FOLDERS = ("example-downloads",)
DISGUISED_MAX_FILES = 1000
EVIDENCE_SKIP_DIRS = {"example-skip-folder"}
ARCHIVE_EXTRACT_MAX = 16 * 1024 * 1024
ARCHIVE_MAX_FILES = 10
ARCHIVE_MAX_MEMBERS = 1000
SHADOW_COPIES_MAX = 1
LOADER_MARKERS = {"example-loader", "example-loader.dll"}
SCRIPT_MOD_EXTS = (".example-script",)

CHEAT_FILE_NAMES = {"example-launcher.exe": "Example cheat launcher"}
CHEAT_ARTIFACTS = [("ExampleLauncherCache", "Example launcher cache", "cache"),
                   ("ExampleLauncher", "Example launcher data folder", "data")]
CHEAT_ARTIFACT_BLOB_EXTS = (".example-blob",)
CHEAT_MUTEXES = {"Local\\Example_Launcher_Mutex": "Example launcher"}
CHEAT_CMDLINE_MARKERS = [(("--example-watchdog", "--example-path"), "Example launcher helper")]
CHEAT_DOMAINS = {"launcher.example.invalid": "Example launcher server"}
SUSPICIOUS_LAUNCH_OPTIONS = ("-example-option",)
GAME_PROCESS_NAMES = {"examplegame.exe"}

HITBOX_HEIGHT = (100.0, 50.0, 200.0)
HITBOX_REVIEW = (0.5, 1.5, 0.9, 0.9)
HITBOX_VIOLATION = (1.0, 3.0, 2.0, 2.0)
HITBOX_LENGTH_NEEDS_THICK = 0.2
HITBOX_OFFSET_NEEDS = (0.5, 0.2)
HITBOX_REF_TOLERANCE = (0.5, 5.0)
HITBOX_SHRINK = 0.1
HITBOX_MOVED = 20.0
SOCKET_LIMITS = (0.5, 2.0)
HITBOX_MAX_ASSETS = 100
HITBOX_MAX_ASSET_BYTES = 1024 * 1024
HITBOX_MAX_TOTAL_BYTES = 16 * 1024 * 1024
HITBOX_MESH_READ = 512 * 1024
OFFICIAL_PHYSICS_FMT = "/game/example/{0}/example_physics"
CHARACTER_PATH_RE = re.compile(r"^/game/example/(\w+)/")
SHARED_SKELETONS = {"/game/example/shared_skeleton"}
SKILL_ACTION_RE = re.compile(r"^/game/example/(\w+)/(?:v(\d+)/)?(\w+)_skill(\d+)$")
SKILL_SLOTS = {"_exampleslot": 1}
CHARACTER_FILE_KEYS = ("_examplecostumes", "_exampleskills")
CHARACTER_FILE_CLASSES = ("ExampleCharacterFile",)
DISGUISE_FOLDER_RE = re.compile(r"/example-model-folder/")
GAME_SCRIPT_PACKAGES = ("/script/examplegame",)
GAME_LOGIC_CLASS_RE = re.compile(r"examplelogic")
HITBOX_REFERENCE = {}
