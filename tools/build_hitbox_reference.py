"""Build Vanguard's list of ORIGINAL hit bodies (HITBOX_REFERENCE in vanguard_rules.py).

Vanguard reads the collision file (PhysicsAsset) inside every skin and compares its hit bodies with
the game's original. With an original on file, any body that got bigger is a violation. Without one,
Vanguard can only flag bodies that are far bigger than a normal body (host review).

Where the originals come from - FModel (it reads the game's own files):
  1. Open FModel on My Hero Ultra Rumble, go to HerovsGame/Content/Character.
  2. Search for  PhysicsAsset , select all results, right click > "Save Properties (.json)".
  3. Run this tool on FModel's export folder (Output\\Exports), for example:
       py -3 tools/build_hitbox_reference.py "C:\\FModel\\Output\\Exports"
Also accepted: single .json files, and .pak files that hold UNMODIFIED collision files.

The tool rewrites only the block between the HITBOX_REFERENCE markers in vanguard_rules.py and
keeps entries it doesn't see again (use --replace to start over). Run it again after a game update
that changes characters, then build a new exe. Standard library only.
"""
import argparse
import ast
import json
import os
from pathlib import Path
import re
import sys
import types

ROOT = Path(__file__).resolve().parents[1]
BEGIN = "# >>> HITBOX_REFERENCE"
END = "# <<< HITBOX_REFERENCE"


def load_scanner():
    """The scanner's own package reader, without starting its window or needing its GUI modules."""
    tree = ast.parse((ROOT / "MHUR_Scanner.py").read_text(encoding="utf-8"))
    tree.body = [n for n in tree.body if not (
        isinstance(n, ast.Import) and any(a.name in ("customtkinter", "psutil", "winreg") for a in n.names)
        or isinstance(n, ast.If) and isinstance(n.test, ast.Compare))]
    ns = {"__name__": "vanguard_reference_tool", "__file__": str(ROOT / "MHUR_Scanner.py"),
          "ctk": types.SimpleNamespace(CTk=object, set_appearance_mode=lambda value: None),
          "winreg": types.SimpleNamespace(), "psutil": types.SimpleNamespace()}
    sys.path.insert(0, str(ROOT))
    exec(compile(tree, str(ROOT / "MHUR_Scanner.py"), "exec"), ns)
    return types.SimpleNamespace(**ns)


# ---------- shapes ----------
def _v(value):
    if isinstance(value, dict):
        return [float(value.get(k, 0.0) or 0.0) for k in ("X", "Y", "Z")]
    if isinstance(value, (list, tuple)) and len(value) >= 3:
        return [float(x) for x in value[:3]]
    return [0.0, 0.0, 0.0]


def _f(value):
    try:
        return abs(float(value))
    except (TypeError, ValueError):
        return 0.0


def shapes_from_agg(agg):
    """AggGeom (FModel JSON or Vanguard's reader) -> [(kind, cx, cy, cz, a, b, c)]"""
    out = []
    if not isinstance(agg, dict):
        return out
    for e in agg.get("SphereElems") or []:
        out.append(("s", *_v(e.get("Center")), _f(e.get("Radius")), 0.0, 0.0))
    for e in agg.get("SphylElems") or []:
        out.append(("c", *_v(e.get("Center")), _f(e.get("Radius")), _f(e.get("Length")), 0.0))
    for e in agg.get("TaperedCapsuleElems") or []:
        out.append(("t", *_v(e.get("Center")), _f(e.get("Radius0")), _f(e.get("Radius1")), _f(e.get("Length"))))
    for e in agg.get("BoxElems") or []:
        out.append(("b", *_v(e.get("Center")), _f(e.get("X")), _f(e.get("Y")), _f(e.get("Z"))))
    for e in agg.get("ConvexElems") or []:
        pts = [_v(p) for p in e.get("VertexData") or []]
        box = e.get("ElemBox")
        if not pts and isinstance(box, dict):
            pts = [_v(box.get("Min")), _v(box.get("Max"))]
        if pts:
            lo = [min(p[i] for p in pts) for i in range(3)]
            hi = [max(p[i] for p in pts) for i in range(3)]
            out.append(("b", *[(lo[i] + hi[i]) / 2 for i in range(3)], *[hi[i] - lo[i] for i in range(3)]))
    return [tuple([s[0]] + [round(x, 3) for x in s[1:]]) for s in out]


# ---------- inputs ----------
def json_package_path(path):
    parts = Path(path).with_suffix("").parts
    low = [p.lower() for p in parts]
    if "content" not in low:
        return None
    i = low.index("content")
    return "/game/" + "/".join(low[i + 1:])


def from_json(path):
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    except (OSError, ValueError):
        return None, None
    exports = data.get("Exports", []) if isinstance(data, dict) else data
    if not isinstance(exports, list) or not any(isinstance(e, dict) and e.get("Type") == "PhysicsAsset" for e in exports):
        return None, None
    bodies = {}
    for e in exports:
        if isinstance(e, dict) and e.get("Type") in ("SkeletalBodySetup", "BodySetup"):
            props = e.get("Properties") or {}
            bone = str(props.get("BoneName") or "").lower()
            if bone:
                bodies.setdefault(bone, []).extend(shapes_from_agg(props.get("AggGeom")))
    return json_package_path(path), bodies


def from_pak(path, sc):
    """Every PhysicsAsset in a (legacy) pak -> {package path: bodies}."""
    found = {}
    with open(path, "rb") as f:
        size = os.path.getsize(path)
        footer = sc.read_pak_footer(f, size)
        if footer is None or footer["encrypted"]:
            print(f"  skipped {path}: not a readable pak")
            return found
        index = sc._read_index(f, footer)
        entries = sc.pak_entry_table(f, footer, index)
        methods = sc.pak_compression_names(f, size, footer)
        for p, e in entries.items():
            if not p.endswith(".uasset"):
                continue
            try:
                ua = sc.pak_read_entry(f, footer, methods, e, 64 << 20)
                pkg = sc.UPackage(ua)
                if not any(pkg.class_of(x) == "PhysicsAsset" for x in pkg.top_exports()):
                    continue
                ue = entries.get(p[:-7] + ".uexp")
                ux = sc.pak_read_entry(f, footer, methods, ue, 64 << 20) if ue else b""
                pkg = sc.UPackage(ua, ux)
            except Exception as exc:                     # one unreadable file shouldn't stop the rest
                print(f"  skipped {p}: {exc}")
                continue
            bodies = {}
            for ex in pkg.exports:
                if pkg.class_of(ex) in ("SkeletalBodySetup", "BodySetup"):
                    props = pkg.props(ex)
                    bone = str(props.get("BoneName") or "").lower()
                    if bone:
                        bodies.setdefault(bone, []).extend(shapes_from_agg(props.get("AggGeom")))
            found[sc.asset_package_path(p)] = bodies
    return found


def collect(inputs):
    sc = None
    found = {}
    for item in inputs:
        item = Path(item)
        files = sorted(item.rglob("*")) if item.is_dir() else [item]
        for f in files:
            low = f.name.lower()
            if low.endswith(".json"):
                key, bodies = from_json(f)
                if key and bodies:
                    found[key] = bodies
            elif low.endswith(".pak"):
                sc = sc or load_scanner()
                found.update({k: v for k, v in from_pak(f, sc).items() if v})
    return found


# ---------- output ----------
def render(reference):
    lines = ["HITBOX_REFERENCE = {"]
    for path in sorted(reference):
        lines.append(f"    {path!r}: {{")
        for bone in sorted(reference[path]):
            lines.append(f"        {bone!r}: {list(reference[path][bone])!r},")
        lines.append("    },")
    lines.append("}")
    return "\n".join(lines) if reference else "HITBOX_REFERENCE = {}"


def read_current(rules_text):
    m = re.search(re.escape(BEGIN) + r".*?\n(.*?)\n" + re.escape(END), rules_text, re.S)
    if not m:
        raise SystemExit(f"vanguard_rules.py has no '{BEGIN}' ... '{END}' block.")
    ns = {}
    exec(m.group(1), {}, ns)
    return m, ns.get("HITBOX_REFERENCE", {})


def write_reference(rules_path, reference):
    text = Path(rules_path).read_text(encoding="utf-8")
    m, _ = read_current(text)
    new = text[:m.start(1)] + render(reference) + text[m.end(1):]
    Path(rules_path).write_text(new, encoding="utf-8")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("inputs", nargs="*", help="FModel export folder(s), .json files or .pak files")
    ap.add_argument("--rules", default=str(ROOT / "vanguard_rules.py"))
    ap.add_argument("--replace", action="store_true", help="drop entries that are not in these inputs")
    ap.add_argument("--list", action="store_true", help="show what the reference holds now")
    args = ap.parse_args(argv)
    if not Path(args.rules).is_file():
        raise SystemExit("vanguard_rules.py not found (the private rules file).")
    _, current = read_current(Path(args.rules).read_text(encoding="utf-8"))
    if args.list or not args.inputs:
        print(f"{len(current)} collision file(s) in the reference:")
        for path in sorted(current):
            print(f"  {path}  ({len(current[path])} bodies)")
        return 0
    found = collect(args.inputs)
    if not found:
        raise SystemExit("No collision files (PhysicsAsset) found in those inputs.")
    reference = {} if args.replace else dict(current)
    changed = [p for p in found if current.get(p) != found[p]]
    reference.update(found)
    write_reference(args.rules, reference)
    print(f"Found {len(found)} collision file(s); {len(changed)} new or changed. Reference now holds {len(reference)}.")
    for p in sorted(changed)[:40]:
        print(f"  + {p}")
    print("Next: run the tests, then build a new exe (Build EXE.cmd) so players get the new reference.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
