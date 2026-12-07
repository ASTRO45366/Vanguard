"""Marker for tests that check the private detection rules (vanguard_rules.py).

Those tests contain real rule values, so they can't be published: they are skipped when
vanguard_rules.py is missing, and tools/export_public.py leaves every test marked with
@full_rules_only out of the public repository.
"""
from pathlib import Path
import unittest

FULL_RULES = (Path(__file__).resolve().parents[1] / "vanguard_rules.py").is_file()


def full_rules_only(obj):
    return unittest.skipUnless(FULL_RULES, "needs the private vanguard_rules.py")(obj)
