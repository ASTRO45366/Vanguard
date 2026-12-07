"""Skin content audit against the real samples (VANGUARD_SAMPLES), including real skins that were
edited here to carry bigger hit bodies or re-linked skills. Private: uses the real rules."""
import importlib.util
import io
import os
from pathlib import Path
import struct
import unittest
from unittest.mock import patch

import test_vanguard as tv
import ue_fixtures as ue
from rules_guard import full_rules_only

scanner = tv.scanner
ROOT = Path(__file__).resolve().parents[1]
SAMPLES = os.environ.get("VANGUARD_SAMPLES", "")


def load_tool():
    spec = importlib.util.spec_from_file_location("build_hitbox_reference", ROOT / "tools" / "build_hitbox_reference.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


if __name__ == "__main__":
    unittest.main()
