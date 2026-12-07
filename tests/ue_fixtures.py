"""Builds small cooked Unreal packages (.uasset/.uexp) and real .pak files for the skin-audit tests.

Only what Vanguard's reader needs is written: a UE 4.27 package summary, the name/import/export
tables and tagged properties. Nothing here comes from the game; every asset is made up.
"""
import struct
import zlib

PAK_MAGIC = b"\xe1\x12\x6f\x5a"


def fstr(text):
    data = text.encode() + b"\0"
    return struct.pack("<i", len(data)) + data


class Package:
    """Collects names, imports and exports; build() returns (uasset, uexp)."""

    def __init__(self):
        self.names = ["None"]
        self.imports = []
        self.exports = []

    def n(self, text):
        if text not in self.names:
            self.names.append(text)
        return struct.pack("<ii", self.names.index(text), 0)

    def imp(self, class_package, class_name, outer, name):
        self.n(class_package), self.n(class_name), self.n(name)
        self.imports.append((class_package, class_name, outer, name))
        return -len(self.imports)

    def script_class(self, module, cls):
        """Import /Script/<module>.<cls> and return the class index."""
        pkg = next((-(i + 1) for i, im in enumerate(self.imports) if im[3] == f"/Script/{module}"), None)
        if pkg is None:
            pkg = self.imp("/Script/CoreUObject", "Package", 0, f"/Script/{module}")
        return self.imp("/Script/CoreUObject", "Class", pkg, cls)

    def object_import(self, package_path, cls_package, cls):
        pkg = self.imp("/Script/CoreUObject", "Package", 0, package_path)
        return self.imp(cls_package, cls, pkg, package_path.rsplit("/", 1)[-1])

    def export(self, cls_index, name, data, outer=0):
        self.n(name)
        self.exports.append([cls_index, outer, name, data])
        return len(self.exports)

    # ---- tagged properties ----
    def tag(self, name, typ, payload, extra=b""):
        return self.n(name) + self.n(typ) + struct.pack("<ii", len(payload), 0) + extra + b"\0" + payload

    def end(self):
        return self.n("None")

    def f(self, name, value):
        return self.tag(name, "FloatProperty", struct.pack("<f", value))

    def name_prop(self, name, value):
        return self.tag(name, "NameProperty", self.n(value))

    def obj(self, name, index):
        return self.tag(name, "ObjectProperty", struct.pack("<i", index))

    def native(self, name, struct_name, fmt, *values):
        return self.tag(name, "StructProperty", struct.pack("<" + fmt, *values), self.n(struct_name) + b"\0" * 16)

    def vec(self, name, x, y, z):
        return self.native(name, "Vector", "3f", x, y, z)

    def rot(self, name, p, y, r):
        return self.native(name, "Rotator", "3f", p, y, r)

    def struct(self, name, struct_name, props):
        return self.tag(name, "StructProperty", props + self.end(), self.n(struct_name) + b"\0" * 16)

    def struct_array(self, name, struct_name, items):
        body = b"".join(item + self.end() for item in items)
        inner = self.n(name) + self.n("StructProperty") + struct.pack("<ii", len(body), 0) + self.n(struct_name) \
            + b"\0" * 16 + b"\0"
        return self.tag(name, "ArrayProperty", struct.pack("<i", len(items)) + inner + body, self.n("StructProperty"))

    def soft(self, path):
        return self.n(path) + fstr("")

    def int_struct_map(self, name, items):
        """MapProperty<int, struct>: items = [(int, props bytes)]."""
        body = struct.pack("<ii", 0, len(items)) + b"".join(struct.pack("<i", k) + v + self.end() for k, v in items)
        return self.tag(name, "MapProperty", body, self.n("IntProperty") + self.n("StructProperty"))

    def int_soft_map(self, name, items):
        body = struct.pack("<ii", 0, len(items)) + b"".join(struct.pack("<i", k) + self.soft(v) for k, v in items)
        return self.tag(name, "MapProperty", body, self.n("IntProperty") + self.n("SoftObjectProperty"))

    def soft_prop(self, name, path):
        return self.tag(name, "SoftObjectProperty", self.soft(path))

    # ---- package ----
    def build(self):
        # The summary layout Vanguard reads (cooked UE 4.27, saved without an engine version).
        def summary(name_off, export_off, import_off, total):
            return (struct.pack("<Iiiii", 0x9E2A83C1, -7, 864, 0, 0) + struct.pack("<i", 0)
                    + struct.pack("<i", total) + fstr("None") + struct.pack("<I", 0x80000000)
                    + struct.pack("<ii", len(self.names), name_off) + struct.pack("<ii", 0, 0)
                    + struct.pack("<ii", len(self.exports), export_off) + struct.pack("<ii", len(self.imports), import_off)
                    + b"\0" * 64)
        size = len(summary(0, 0, 0, 0))
        names = b"".join(fstr(t) + b"\0\0\0\0" for t in self.names)
        imports = b"".join(self.n(a) + self.n(b) + struct.pack("<i", outer) + self.n(c) for a, b, outer, c in self.imports)
        name_off = size
        import_off = name_off + len(names)
        export_off = import_off + len(imports)
        total = export_off + 104 * len(self.exports)
        exports, uexp, pos = b"", b"", total
        for cls, outer, name, data in self.exports:
            exports += (struct.pack("<iiii", cls, 0, 0, outer) + self.n(name) + struct.pack("<I", 0)
                        + struct.pack("<qq", len(data), pos) + b"\0" * (12 + 16 + 4 + 4 + 4 + 20))
            uexp += data
            pos += len(data)
        uasset = summary(name_off, export_off, import_off, total) + names + imports + exports
        assert len(uasset) == total
        return uasset, uexp + b"\xc1\x83\x2a\x9e"


# ---------- assets ----------
def capsule(pkg, radius, length, center=(0.0, 0.0, 0.0), rotation=(0.0, 0.0, 0.0)):
    return pkg.vec("Center", *center) + pkg.rot("Rotation", *rotation) + pkg.f("Radius", radius) + pkg.f("Length", length)


def physics_asset(name, bodies):
    """bodies = [(bone, [(radius, length, center), ...])] -> (uasset, uexp)."""
    p = Package()
    pa_cls = p.script_class("Engine", "PhysicsAsset")
    body_cls = p.script_class("Engine", "SkeletalBodySetup")
    pa = p.export(pa_cls, name, p.end() + b"\0\0\0\0")
    for i, (bone, caps) in enumerate(bodies):
        agg = p.struct("AggGeom", "KAggregateGeom",
                       p.struct_array("SphylElems", "KSphylElem", [capsule(p, r, l, c) for r, l, c in caps]))
        p.export(body_cls, f"SkeletalBodySetup_{i}", p.name_prop("BoneName", bone) + agg + p.end() + b"\0\0\0\0", pa)
    return p.build()


def skeletal_mesh(name, physics_path, height, bones, sockets=()):
    """bones = [(name, parent, (x, y, z))]; sockets = [(name, bone, location, scale)]."""
    p = Package()
    mesh_cls = p.script_class("Engine", "SkeletalMesh")
    sock_cls = p.script_class("Engine", "SkeletalMeshSocket")
    props = b""
    if physics_path:
        props += p.obj("PhysicsAsset", p.object_import(physics_path, "/Script/Engine", "PhysicsAsset"))
    native = struct.pack("<i", 0) + b"\x01\x00" + struct.pack("<7f", 0, 0, height / 2, 40, 20, height / 2, height)
    native += struct.pack("<i", 0)                              # no materials
    native += struct.pack("<i", len(bones)) + b"".join(p.n(b) + struct.pack("<i", parent) for b, parent, _ in bones)
    native += struct.pack("<i", len(bones)) + b"".join(struct.pack("<10f", 0, 0, 0, 1, *loc, 1, 1, 1) for _, _, loc in bones)
    native += struct.pack("<i", 0)
    mesh = p.export(mesh_cls, name, props + p.end() + native)
    for sname, bone, loc, scale in sockets:
        p.export(sock_cls, sname, p.name_prop("SocketName", sname) + p.name_prop("BoneName", bone)
                 + p.vec("RelativeLocation", *loc) + p.vec("RelativeScale", *scale) + p.end() + b"\0\0\0\0", mesh)
    return p.build()


def logic_asset(name, module="Engine", cls="BlueprintGeneratedClass"):
    p = Package()
    p.export(p.script_class(module, cls), name, p.end() + b"\0\0\0\0")
    return p.build()


def character_file(name, cls, costume_key, costumes, skills_key, skills, extra=None):
    """costumes = [(id, mesh path)], skills = [(variation, {slot: blueprint path})]."""
    p = Package()
    props = p.int_soft_map(costume_key, costumes)
    props += p.int_struct_map(skills_key, [(var, b"".join(p.soft_prop(k, v) for k, v in slots.items()))
                                           for var, slots in skills])
    if extra:
        props += p.f(extra, 1.0)
    p.export(p.script_class("GameModule", cls), name, props + p.end() + b"\0\0\0\0")
    return p.build()


# ---------- pak files ----------
def _entry_record(offset, size, usize, comp, blocks, block_size):
    rec = struct.pack("<QQQI", offset, size, usize, comp) + b"\0" * 20
    if comp:
        rec += struct.pack("<I", len(blocks)) + b"".join(struct.pack("<QQ", a, b) for a, b in blocks)
    return rec + b"\0" + struct.pack("<I", block_size)


def write_pak(files, version=3, compress=False, methods=("Zlib",)):
    """files = {path under HerovsGame/Content/: bytes}. v3 legacy index or v11 encoded index."""
    mount = "../../../HerovsGame/Content/"
    body = bytearray()
    records = []
    for path, data in files.items():
        offset = len(body)
        if compress:
            packed = zlib.compress(data)
            head = len(_entry_record(0, 0, 0, 1, [(0, 0)], 0))
            start = head if version >= 5 else offset + head
            blocks = [(start, start + len(packed))]
            rec = _entry_record(offset, len(packed), len(data), 1, blocks, len(data))
            body += rec + packed
            records.append((path, rec, offset, len(packed), len(data), 1))
        else:
            rec = _entry_record(offset, len(data), len(data), 0, [], 0)
            body += rec + data
            records.append((path, rec, offset, len(data), len(data), 0))
    if version < 10:
        index = fstr(mount) + struct.pack("<i", len(records)) + b"".join(fstr(p) + rec for p, rec, *_ in records)
        footer = (b"\0" if version >= 4 else b"") + PAK_MAGIC + struct.pack("<IQQ", version, len(body), len(index)) + b"\0" * 20
        if version >= 8:
            footer += b"".join(m.encode().ljust(32, b"\0") for m in methods) + b"\0" * 32 * (5 - len(methods))
        return bytes(body + index + footer)
    enc = b""
    where = {}
    for path, rec, offset, packed, usize, comp in records:
        where[path] = len(enc)
        value = (1 << 31) | (1 << 30) | (1 << 29) | (comp << 23) | ((1 if comp else 0) << 6)
        if comp:
            value |= 0x3F
        enc += struct.pack("<I", value) + (struct.pack("<I", usize) if comp else b"")
        enc += struct.pack("<II", offset, usize) + (struct.pack("<I", packed) if comp else b"")
    dirs = {}
    for path in files:
        d, _, n = path.rpartition("/")
        dirs.setdefault(d + "/", []).append(n)
    fdi = struct.pack("<i", len(dirs))
    for d, names in dirs.items():
        fdi += fstr(d) + struct.pack("<i", len(names)) + b"".join(fstr(n) + struct.pack("<i", where[d + n]) for n in names)
    fdi_off = len(body)
    index = (fstr(mount) + struct.pack("<iQ", len(records), 0) + struct.pack("<I", 0) + struct.pack("<I", 1)
             + struct.pack("<QQ", fdi_off, len(fdi)) + b"\0" * 20 + struct.pack("<I", len(enc)) + enc + struct.pack("<I", 0))
    index_off = fdi_off + len(fdi)
    footer = b"\0" * 16 + b"\0" + PAK_MAGIC + struct.pack("<IQQ", version, index_off, len(index)) + b"\0" * 20
    footer += b"".join(m.encode().ljust(32, b"\0") for m in methods) + b"\0" * 32 * (5 - len(methods))
    return bytes(body + fdi + index + footer)


def package_files(folder, name, assets):
    """(uasset, uexp) -> {folder/name.uasset: ..., folder/name.uexp: ...}"""
    ua, ux = assets
    return {f"{folder}/{name}.uasset": ua, f"{folder}/{name}.uexp": ux}
