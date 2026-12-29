"""Skin content audit: hit bodies hidden in skins, models that borrow another character's hit bodies,
re-linked skills and logic hidden in model folders. Every asset here is generated (ue_fixtures.py)
and the rules are test values, so these tests say nothing about the real limits."""
import io
import re
import struct
import unittest
from unittest.mock import patch

import test_vanguard as tv
import ue_fixtures as ue

scanner = tv.scanner

TEST_RULES = {
    "HITBOX_HEIGHT": (200.0, 100.0, 300.0),
    "HITBOX_REVIEW": (0.30, 0.90, 0.50, 0.30),
    "HITBOX_VIOLATION": (0.70, 1.80, 1.00, 0.80),
    "HITBOX_LENGTH_NEEDS_THICK": 0.10,
    "HITBOX_OFFSET_NEEDS": (0.30, 0.10),
    "HITBOX_REF_TOLERANCE": (0.30, 3.0),
    "HITBOX_SHRINK": 0.30,
    "HITBOX_MOVED": 10.0,
    "SOCKET_LIMITS": (0.25, 1.0),
    "HITBOX_MAX_ASSETS": 500,
    "HITBOX_MAX_ASSET_BYTES": 4 << 20,
    "HITBOX_MAX_TOTAL_BYTES": 32 << 20,
    "HITBOX_MESH_READ": 1 << 20,
    "HITBOX_REFERENCE": {},
    "OFFICIAL_PHYSICS_FMT": "/game/testchars/c{0}/body/c{0}_hits",
    "CHARACTER_PATH_RE": re.compile(r"^/game/testchars/c(\d+)/"),
    "SHARED_SKELETONS": {"/game/testchars/shared/rig"},
    "SKILL_ACTION_RE": re.compile(r"^/game/testchars/c(\d+)/(?:v(\d+)/)?moves/c(\d+)_move(\d+)$"),
    "SKILL_SLOTS": {"_slota": 1, "_slotb": 2},
    "CHARACTER_FILE_KEYS": ("_looks", "_moves"),
    "CHARACTER_FILE_CLASSES": ("TestCharacterFile",),
    "DISGUISE_FOLDER_RE": re.compile(r"/body/"),
    "GAME_SCRIPT_PACKAGES": ("/script/testgame",),
    "GAME_LOGIC_CLASS_RE": re.compile(r"tuning", re.I),
    "GAME_MARKERS": (b"herovsgame",),
}
BONES = [("root", -1, (0, 0, 0)), ("pelvis", 0, (0, 0, 100)), ("spine", 1, (0, 0, 30)), ("skull", 2, (0, 0, 50))]
HITS = "/Game/TestChars/C07/Body/C07_Hits"


def normal_bodies(scale=1.0):
    return [("pelvis", [(15 * scale, 20 * scale, (0, 0, 0))]), ("spine", [(20 * scale, 30 * scale, (0, 0, 10))]),
            ("skull", [(12 * scale, 10 * scale, (0, 0, 5))])]


def skin(bodies=None, mesh=True, physics_path=HITS, sockets=(), extra=None):
    files = {}
    if bodies is not None:
        files.update(ue.package_files("TestChars/C07/Body", "C07_Hits", ue.physics_asset("C07_Hits", bodies)))
    if mesh:
        files.update(ue.package_files("TestChars/C07/Body", "C07_Model",
                                      ue.skeletal_mesh("C07_Model", physics_path, 200.0, BONES, sockets)))
    files.update(extra or {})
    return files


class SkinAuditTests(unittest.TestCase):
    def setUp(self):
        p = patch.dict(tv.scanner_ns, TEST_RULES)
        p.start()
        self.addCleanup(p.stop)

    def check(self, files, version=3, compress=False, prof=None, methods=("Zlib",)):
        blob = ue.write_pak(files, version, compress, methods)
        return scanner.analyze_stream(io.BytesIO(blob), len(blob), "Skin_P.pak", prof or scanner.PROFILE_MODS)

    def assertVerdict(self, files, verdict, category=None, **kw):
        res = self.check(files, **kw)
        self.assertEqual(res["verdict"], verdict, res["reasons"])
        if category:
            self.assertIn(category, [c for c, _ in res["reasons"]])
        return res

    # ---- hit bodies ----
    def test_normal_skin_collision_is_clean_in_every_pak_layout(self):
        for version in (3, 11):
            for compress in (False, True):
                with self.subTest(version=version, compress=compress):
                    self.assertVerdict(skin(normal_bodies()), "CLEAN", version=version, compress=compress)

    def test_oversized_hit_body_needs_review(self):
        for version in (3, 11):
            with self.subTest(version=version):
                res = self.assertVerdict(skin(normal_bodies() + [("spine", [(80, 40, (0, 0, 0))])]), "REVIEW",
                                         "Possible Hitbox Change", version=version, compress=True)
                self.assertIn("spine", res["reasons"][0][1])
                self.assertIn("C07_Hits", res["reasons"][0][1])

    def test_absurd_hit_body_is_a_violation(self):
        self.assertVerdict(skin([("spine", [(170, 50, (0, 0, 0))])]), "VIOLATION", "Hitbox Modification")

    def test_body_far_from_its_bone_needs_review(self):
        self.assertVerdict(skin(normal_bodies() + [("skull", [(25, 60, (130, 0, 0))])]), "REVIEW", "Possible Hitbox Change")

    def test_long_thin_body_like_a_weapon_is_not_flagged(self):
        self.assertVerdict(skin(normal_bodies() + [("spine", [(6, 170, (0, 60, 0))])]), "CLEAN")

    def test_collision_file_without_a_model_needs_review(self):
        self.assertVerdict(skin(normal_bodies(), mesh=False), "REVIEW", "Possible Hitbox Change")

    def test_growth_over_the_original_is_a_violation(self):
        ref = {"/game/testchars/c07/body/c07_hits": {
            "pelvis": [("c", 0, 0, 0, 15.0, 20.0, 0)], "spine": [("c", 0, 0, 10, 20.0, 30.0, 0)],
            "skull": [("c", 0, 0, 5, 12.0, 10.0, 0)]}}
        with patch.dict(tv.scanner_ns, {"HITBOX_REFERENCE": ref}):
            self.assertVerdict(skin(normal_bodies()), "CLEAN")
            self.assertVerdict(skin(normal_bodies(0.8)), "CLEAN")                    # smaller is no advantage
            self.assertVerdict(skin(normal_bodies(1.3)), "VIOLATION", "Hitbox Modification")
            self.assertVerdict(skin(normal_bodies(), mesh=False), "CLEAN")           # identical file on its own
            extra = normal_bodies() + [("root", [(30, 100, (0, 0, 0))])]
            self.assertVerdict(skin(extra), "VIOLATION", "Hitbox Modification")
            moved = [("pelvis", [(15, 20, (0, 0, 0))]), ("spine", [(20, 30, (0, 40, 10))]), ("skull", [(12, 10, (0, 0, 5))])]
            self.assertVerdict(skin(moved), "REVIEW", "Possible Hitbox Change")
            # extra small bodies: not bigger, but they reach places the original can't be hit
            arms = normal_bodies() + [("root", [(5, 20, (0, 0, 0))])]
            res = self.assertVerdict(skin(arms), "CLEAN")                       # a note, not a problem
            self.assertEqual(res["notes"][0][0], "Hitbox Shape Changed")
            self.assertIn("No clear enlargement", res["notes"][0][1])
            # many small extra bodies that add up to more than the original
            many = normal_bodies() + [(f"extra{i}", [(12, 20, (0, 0, 0))]) for i in range(12)]
            self.assertVerdict(skin(many), "REVIEW", "Possible Hitbox Change")
            # somewhat fewer or smaller bodies than the original: fine
            self.assertVerdict(skin(normal_bodies()[:2]), "CLEAN")
            self.assertVerdict(skin(normal_bodies(0.8)), "CLEAN")
            # far smaller: harder to hit
            self.assertVerdict(skin(normal_bodies(0.5)), "REVIEW", "Hitbox Smaller")
            self.assertVerdict(skin([("skull", [(5, 5, (0, 0, 5))])]), "REVIEW", "Hitbox Smaller")
            self.assertVerdict(skin([]), "REVIEW", "Hitbox Smaller")            # no hit bodies at all

    def test_primary_link_distinguishes_cloth_from_character_collision(self):
        aux = "/Game/TestChars/C07/Body/Sim"
        files = ue.package_files("TestChars/C07/Body", "Sim",
                                 ue.physics_asset("Sim", [("spine", [(180, 90, (0, 0, 0))])]))
        ref = {HITS.lower(): {"spine": [("c", 0, 0, 0, 20.0, 30.0, 0)]}}
        with patch.dict(tv.scanner_ns, {"HITBOX_REFERENCE": ref}):
            for prof in (scanner.PROFILE_MODS, scanner.PROFILE_DEEP):
                for version in (3, 11):
                    options = dict(prof=prof, version=version, compress=True)
                    result = self.assertVerdict(skin(extra=files), "CLEAN", **options)
                    self.assertFalse(result.get("notes"))
                    self.assertVerdict(skin(physics_path=aux, extra=files), "VIOLATION",
                                       "Hitbox Modification", **options)
            self.assertVerdict(files, "REVIEW", "Possible Hitbox Change")
            self.assertVerdict(skin(normal_bodies(4), mesh=False), "VIOLATION", "Hitbox Modification")
            self.assertVerdict(skin(normal_bodies(4), physics_path=aux, extra=files), "VIOLATION")

    def test_shared_collision_checks_every_character(self):
        other = "/Game/TestChars/C09/Body/C09_Hits"
        large = [("spine", [(35, 60, (0, 0, 0))])]
        files = ue.package_files("TestChars/C09/Body", "C09_Hits", ue.physics_asset("C09_Hits", large))
        files.update(ue.package_files("TestChars/C09/Body", "C09_Model",
                                      ue.skeletal_mesh("C09_Model", other, 200, BONES)))
        refs = {HITS.lower(): {"spine": [("c", 0, 0, 0, 20, 30, 0)]},
                other.lower(): {"spine": [("c", 0, 0, 0, 35, 60, 0)]}}
        with patch.dict(tv.scanner_ns, {"HITBOX_REFERENCE": refs}):
            self.assertVerdict(files, "CLEAN")
            self.assertVerdict(skin(physics_path=other, extra=files), "VIOLATION", "Hitbox Modification")

    def test_unresolved_costume_link_is_review_only(self):
        ref = {HITS.lower(): {"spine": [("c", 0, 0, 0, 20, 30, 0)]}}
        missing = "/Game/TestChars/C07/Body/C07_Model_PhysicsAsset"
        with patch.dict(tv.scanner_ns, {"HITBOX_REFERENCE": ref}):
            self.assertVerdict(skin(), "CLEAN")
            self.assertVerdict(skin(physics_path=missing), "REVIEW", "Unverified Physics Link")
            ref[missing.lower()] = ref[HITS.lower()]
            self.assertVerdict(skin(physics_path=missing), "CLEAN")

    def test_more_small_bodies_are_a_note_unless_individual_evidence_exists(self):
        ref = {HITS.lower(): {"spine": [("c", 0, 0, 0, 20, 30, 0)], "skull": [("c", 0, 0, 0, 10, 10, 0)]}}
        rig = [("hand", [(10, 10, (0, 0, 0))]), ("spine", [(10, 10, (0, 0, 0))]),
               ("skull", [(10, 10, (0, 0, 0))])]
        with patch.dict(tv.scanner_ns, {"HITBOX_REFERENCE": ref, "HITBOX_SHRINK": 0.8}):
            result = self.assertVerdict(skin(rig), "CLEAN")
            self.assertEqual(result["notes"][0][0], "Hitbox Smaller")
            self.assertVerdict(skin(rig + [("neck", [(60, 60, (0, 0, 0))])]), "VIOLATION")
            self.assertVerdict(skin([rig[0], rig[2], ("spine", [(10, 10, (0, 80, 0))])]), "REVIEW",
                               "Possible Hitbox Change")
            self.assertVerdict(skin([]), "REVIEW", "Hitbox Smaller")
            self.assertVerdict(skin(normal_bodies(0.01)), "REVIEW", "Hitbox Smaller")
            self.assertVerdict(skin(rig + [("strap", [(1, 120, (0, 0, 0))])]), "CLEAN")

    def test_overlapping_shapes_do_not_prove_a_larger_body(self):
        ref = {HITS.lower(): {"spine": [("c", 0, 0, 0, 20, 30, 0)]}}
        with patch.dict(tv.scanner_ns, {"HITBOX_REFERENCE": ref}):
            parts = [("spine", [(20, 30, (0, 0, 0)), (10, 60, (0, 0, 0))])]
            self.assertVerdict(skin(parts), "REVIEW", "Possible Hitbox Change")

    def test_model_borrowing_another_characters_hit_bodies(self):
        other = "/Game/TestChars/C09/Body/C09_Hits"
        self.assertVerdict(skin(None, physics_path=other), "REVIEW", "Possible Hitbox Change")
        self.assertVerdict(skin(None, physics_path=HITS), "CLEAN")      # its own original collision file
        refs = {"/game/testchars/c07/body/c07_hits": {"spine": [("c", 0, 0, 0, 20.0, 30.0, 0)]},
                "/game/testchars/c09/body/c09_hits": {"spine": [("c", 0, 0, 0, 35.0, 60.0, 0)]}}
        with patch.dict(tv.scanner_ns, {"HITBOX_REFERENCE": refs}):
            self.assertVerdict(skin(None, physics_path=other), "VIOLATION", "Hitbox Modification")
            small = {"/game/testchars/c07/body/c07_hits": refs["/game/testchars/c09/body/c09_hits"],
                     "/game/testchars/c09/body/c09_hits": refs["/game/testchars/c07/body/c07_hits"]}
        with patch.dict(tv.scanner_ns, {"HITBOX_REFERENCE": small}):
            # borrowing a far smaller character's bodies makes this one much harder to hit
            self.assertVerdict(skin(None, physics_path=other), "REVIEW", "Hitbox Smaller")

    def test_scaled_attachment_point_needs_review(self):
        self.assertVerdict(skin(normal_bodies(), sockets=[("hand_point", "spine", (0, 0, 0), (2.0, 2.0, 2.0))]),
                           "REVIEW", "Possible Hitbox Change")
        self.assertVerdict(skin(normal_bodies(), sockets=[("hand_point", "spine", (5, 0, 0), (1.0, 1.0, 1.0))]), "CLEAN")

    def test_shared_skeleton_replacement_needs_review(self):
        rig = ue.logic_asset("Rig", cls="Skeleton")
        self.assertVerdict({**ue.package_files("TestChars/Shared", "Rig", rig)}, "REVIEW", "Possible Hitbox Change")

    # ---- logic hidden in a model folder ----
    def test_logic_in_a_model_folder_needs_review(self):
        for module, cls in (("Engine", "BlueprintGeneratedClass"), ("Engine", "DataTable"), ("TestGame", "MoveTuning")):
            with self.subTest(cls=cls):
                files = ue.package_files("TestChars/C07/Body", "T_C07_Face", ue.logic_asset("T_C07_Face", module, cls))
                self.assertVerdict(files, "REVIEW", "Hidden Logic Asset")
        for module, cls in (("Engine", "Texture2D"), ("TestGame", "FaceLook")):
            with self.subTest(cls=cls):
                quiet = ue.package_files("TestChars/C07/Body", "T_C07_Face", ue.logic_asset("T_C07_Face", module, cls))
                self.assertVerdict(quiet, "CLEAN")

    # ---- character file ----
    def character(self, looks=None, moves=None, extra=None):
        looks = looks or [(7000, "/Game/TestChars/C07/Body/C07_Model.C07_Model")]
        moves = moves or [(1, {"_slotA": "/Game/TestChars/C07/V01/Moves/C07_Move1.C07_Move1_C",
                               "_slotB": "/Game/TestChars/C07/V01/Moves/C07_Move2.C07_Move2_C"})]
        data = ue.character_file("CF_C07", "TestCharacterFile", "_looks", looks, "_moves", moves, extra)
        return ue.package_files("TestChars/C07", "CF_C07", data)

    def test_character_file_with_original_links_is_clean(self):
        self.assertVerdict(self.character(), "CLEAN")

    def test_character_file_skill_relinks(self):
        bad = {
            "other character": "/Game/TestChars/C09/V01/Moves/C09_Move1.C09_Move1_C",
            "custom blueprint": "/Game/TestChars/C07/Body/Anything.Anything_C",
        }
        for why, path in bad.items():
            with self.subTest(why=why):
                moves = [(1, {"_slotA": path, "_slotB": "/Game/TestChars/C07/V01/Moves/C07_Move2.C07_Move2_C"})]
                self.assertVerdict(self.character(moves=moves), "VIOLATION", "Skill Link Changed")
        swapped = [(1, {"_slotA": "/Game/TestChars/C07/V01/Moves/C07_Move2.C07_Move2_C",
                        "_slotB": "/Game/TestChars/C07/V01/Moves/C07_Move1.C07_Move1_C"})]
        self.assertVerdict(self.character(moves=swapped), "REVIEW", "Character File Change")
        other_var = [(1, {"_slotA": "/Game/TestChars/C07/V02/Moves/C07_Move1.C07_Move1_C",
                          "_slotB": "/Game/TestChars/C07/V01/Moves/C07_Move2.C07_Move2_C"})]
        self.assertVerdict(self.character(moves=other_var), "REVIEW", "Character File Change")
        default_folder = [(1, {"_slotA": "/Game/TestChars/C07/Moves/C07_Move1.C07_Move1_C",
                               "_slotB": "/Game/TestChars/C07/V01/Moves/C07_Move2.C07_Move2_C"})]
        self.assertVerdict(self.character(moves=default_folder), "CLEAN")

    def test_character_file_costume_from_another_character(self):
        looks = [(7000, "/Game/TestChars/C09/Body/C09_Model.C09_Model")]
        self.assertVerdict(self.character(looks=looks), "REVIEW", "Possible Hitbox Change")

    def test_character_file_extra_settings_need_review(self):
        self.assertVerdict(self.character(extra="_moveSpeed"), "REVIEW", "Character File Change")

    # ---- robustness ----
    def test_broken_or_fake_assets_never_flag_or_crash(self):
        junk = {
            "TestChars/C07/Body/C07_Hits.uasset": b"\xc1\x83\x2a\x9e" + b"\xff" * 300,
            "TestChars/C07/Body/C07_Hits.uexp": b"\x00" * 50,
            "TestChars/C07/Body/SK_Broken.uasset": struct.pack("<Ii", 0x9E2A83C1, -7) + b"\x7f" * 60,
            "TestChars/C07/Body/PA_Empty.uasset": b"",
        }
        for version in (3, 11):
            with self.subTest(version=version):
                self.assertVerdict(junk, "CLEAN", version=version)
        ua, ux = ue.physics_asset("C07_Hits", normal_bodies())
        cut = {"TestChars/C07/Body/C07_Hits.uasset": ua, "TestChars/C07/Body/C07_Hits.uexp": ux[:40]}
        self.assertIn(self.check(cut)["verdict"], ("CLEAN", "REVIEW"))

    def test_unreadable_collision_file_is_reported(self):
        files = ue.package_files("TestChars/C07/Mesh", "SK_C07_PhysicsAsset",
                                 ue.physics_asset("SK_C07_PhysicsAsset", normal_bodies()))
        res = self.check(files, version=11, compress=True, methods=("Oodle",))
        self.assertEqual(res["verdict"], "REVIEW", res["reasons"])
        self.assertTrue(any("could not be checked" in d for _, d in res["reasons"]))

    def test_audit_findings_join_a_violation(self):
        res = self.assertVerdict(skin([("spine", [(170, 50, (0, 0, 0))]), ("skull", [(80, 20, (0, 0, 0))])]),
                                 "VIOLATION", "Hitbox Modification")
        self.assertEqual(res["reasons"][0][0], "Hitbox Modification")

    def test_deep_scan_runs_the_same_audit(self):
        self.assertVerdict(skin([("spine", [(170, 50, (0, 0, 0))])]), "VIOLATION", "Hitbox Modification",
                           prof=scanner.PROFILE_DEEP)

    def test_collision_file_in_an_iostore_package_needs_review(self):
        toc = b"-==--==--==--==-" + b"\0" * 32 + b"TestChars/C07/Mesh/SK_C07_PhysicsAsset.uasset\0"
        res = scanner.analyze_stream(io.BytesIO(toc), len(toc), "Skin_P.utoc", scanner.PROFILE_MODS)
        self.assertEqual(res["verdict"], "REVIEW", res["reasons"])

    def test_reference_tool_reads_fmodel_exports(self):
        import importlib.util
        import json
        import tempfile
        from pathlib import Path
        spec = importlib.util.spec_from_file_location("brt", tv.ROOT / "tools" / "build_hitbox_reference.py")
        tool = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(tool)
        export = [
            {"Type": "PhysicsAsset", "Name": "C07_Hits", "Properties": {}},
            {"Type": "SkeletalBodySetup", "Name": "SkeletalBodySetup_0", "Outer": "C07_Hits",
             "Properties": {"BoneName": "spine", "AggGeom": {"SphylElems": [
                 {"Center": {"X": 1.0, "Y": 2.0, "Z": 3.0}, "Rotation": {"Pitch": 0, "Yaw": 90, "Roll": 0},
                  "Radius": 20.0, "Length": 30.0}]}}},
            {"Type": "SkeletalBodySetup", "Name": "SkeletalBodySetup_1", "Outer": "C07_Hits",
             "Properties": {"BoneName": "skull", "AggGeom": {"SphereElems": [{"Radius": 12.5}],
                                                             "BoxElems": [{"X": 4, "Y": 5, "Z": 6}]}}},
        ]
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp, "Exports", "HerovsGame", "Content", "TestChars", "C07", "Body")
            out.mkdir(parents=True)
            (out / "C07_Hits.json").write_text(json.dumps(export), encoding="utf-8")
            (out / "Other.json").write_text(json.dumps([{"Type": "Texture2D"}]), encoding="utf-8")
            rules = Path(tmp, "rules.py")
            rules.write_text("# >>> HITBOX_REFERENCE x\nHITBOX_REFERENCE = {}\n# <<< HITBOX_REFERENCE\n", encoding="utf-8")
            self.assertEqual(tool.main([str(Path(tmp, "Exports")), "--rules", str(rules)]), 0)
            ns = {}
            exec(rules.read_text(encoding="utf-8"), ns)
        ref = ns["HITBOX_REFERENCE"]
        self.assertEqual(list(ref), ["/game/testchars/c07/body/c07_hits"])
        self.assertEqual(ref["/game/testchars/c07/body/c07_hits"]["spine"], [("c", 1.0, 2.0, 3.0, 20.0, 30.0, 0.0)])
        self.assertEqual(len(ref["/game/testchars/c07/body/c07_hits"]["skull"]), 2)
        # and the scanner uses it: an identical file is clean, a grown one is a violation
        with patch.dict(tv.scanner_ns, {"HITBOX_REFERENCE": ref}):
            same = [("spine", [(20, 30, (1, 2, 3))]), ("skull", [(12.5, 0, (0, 0, 0))])]
            self.assertVerdict(skin(same), "CLEAN")
            self.assertVerdict(skin([("spine", [(32, 30, (1, 2, 3))])]), "VIOLATION", "Hitbox Modification")

    def test_menu_and_map_collision_files_are_not_hitboxes(self):
        # a GUI mod's title-screen city: huge, but nobody gets hit by it
        files = ue.package_files("GUI/OutGame/Title/City", "City_PhysicsAsset",
                                 ue.physics_asset("City_PhysicsAsset", [("town_block", [(8000, 26000, (0, 0, 0))])]))
        files.update(ue.package_files("GUI/OutGame/Title/City", "City",
                                      ue.skeletal_mesh("City", "/Game/GUI/OutGame/Title/City/City_PhysicsAsset", 200.0,
                                                       [("town_block", -1, (0, 0, 0))],
                                                       [("big", "town_block", (0, 0, 0), (9.0, 9.0, 9.0))])))
        self.assertVerdict(files, "CLEAN")

    def test_package_paths(self):
        self.assertEqual(scanner.asset_package_path("herovsgame/content/a/b/c.uasset"), "/game/a/b/c")
        self.assertEqual(scanner.asset_package_path("herovsgame/plugins/extra/content/x.uexp"), "/extra/x")
        self.assertEqual(scanner.object_package_path("/Game/A/B_Hits.B_Hits"), "/game/a/b_hits")
        self.assertEqual(scanner.object_package_path("/Game/A/BP_X.BP_X_C"), "/game/a/bp_x")


if __name__ == "__main__":
    unittest.main()
