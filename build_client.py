"""Build the single-file Windows client.

    python build_client.py               build with the release secret in .env (Nuitka)
    python build_client.py --new-secret  make a NEW release secret first (do this for every public release)
    python build_client.py --packer pyinstaller   old fallback, only if Nuitka can't build here

By default this compiles the client with Nuitka, which turns the Python into C and then into a
native Windows exe. There is no Python bytecode inside the result, so the public tools that unpack
and decompile a PyInstaller exe (pyinstxtractor, decompyle, etc.) have nothing to work on - this is
what makes a leaked exe much harder to read than the old PyInstaller build. Nuitka needs a C
compiler; when it finds none it downloads a private MinGW the first time (so the first build is
slower and needs internet). If that is impossible on a machine, --packer pyinstaller still works.

The release secret is never stored in the exe as plain text: every build splits it into random
pieces (a generated vanguard_seal module that exists only in the temporary build folder) that are
put back together at runtime. Next to the exe the build writes dist/<name>.build.json with the exe's
SHA-256 and a short ID of the secret (not the secret), so the release script can check that the exe
and the secret it uploads to the server match.
"""
import ast
import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile

SECRET_KEY = "VANGUARD_BUILD_SECRET"


def secret_id(secret):
    """Short, non-reversible ID of a release secret (safe to print and store)."""
    if isinstance(secret, str):
        secret = secret.encode("utf-8")
    return hashlib.sha256(b"vanguard-secret-id|" + secret).hexdigest()[:16]


def read_env_secret(env_path):
    if not env_path.is_file():
        return ""
    value = ""
    for line in env_path.read_text(encoding="utf-8-sig").splitlines():
        key, separator, val = line.strip().partition("=")
        if separator and key == SECRET_KEY:
            value = val.strip().strip("\"'")
    return value


def write_env_secret(env_path, new_secret):
    """Replace (or add) VANGUARD_BUILD_SECRET in .env, keeping every other line as it is."""
    lines = env_path.read_text(encoding="utf-8-sig").splitlines() if env_path.is_file() else []
    out, done = [], False
    for line in lines:
        if line.strip().partition("=")[0] == SECRET_KEY:
            if not done:
                out.append(f"{SECRET_KEY}={new_secret}")
                done = True
            continue
        out.append(line)
    if not done:
        out.insert(0, f"{SECRET_KEY}={new_secret}")
    tmp = env_path.with_name(env_path.name + ".tmp")
    tmp.write_text("\n".join(out) + "\n", encoding="utf-8")
    os.replace(tmp, env_path)


def make_seal(secret, rng=None):
    """Python source for a module whose unseal() returns `secret`.

    The secret is XOR-split into 4-7 random shares; each share is rotated by a random amount,
    maybe reversed, hex-encoded and stored under a random name. Nothing in the module (or the
    exe) contains the secret itself, so it can't be found by searching the file for text."""
    rng = rng or secrets.SystemRandom()
    secret = bytes(secret)
    n = rng.randint(4, 7)
    shares = [secrets.token_bytes(len(secret)) for _ in range(n - 1)]
    last = bytearray(secret)
    for share in shares:
        for i, c in enumerate(share):
            last[i] ^= c
    shares.append(bytes(last))
    rng.shuffle(shares)
    names, rows, entries = set(), [], []
    for share in shares:
        rot = rng.randrange(1, len(share))
        rev = rng.random() < 0.5
        stored = share[rot:] + share[:rot]
        if rev:
            stored = stored[::-1]
        name = "_" + secrets.token_hex(4)
        while name in names:
            name = "_" + secrets.token_hex(4)
        names.add(name)
        rows.append(f'{name} = "{stored.hex()}"')
        entries.append(f"({name}, {rot}, {rev})")
    return "\n".join([
        '"""Generated for one build. Never committed or shared."""',
        *rows,
        "",
        "",
        "def _piece(text, rot, rev):",
        "    data = bytes.fromhex(text)",
        "    if rev:",
        "        data = data[::-1]",
        "    return data[-rot:] + data[:-rot]",
        "",
        "",
        "def unseal():",
        f"    out = bytearray({len(secret)})",
        f"    for text, rot, rev in ({', '.join(entries)},):",
        "        for i, c in enumerate(_piece(text, rot, rev)):",
        "            out[i] ^= c",
        "    return bytes(out)",
        "",
    ])


def check_seal(source, secret):
    ns = {}
    exec(compile(source, "vanguard_seal.py", "exec"), ns)       # our own generated code
    if ns["unseal"]() != secret:
        raise SystemExit("Internal error: the sealed release secret did not round-trip.")
    for form in (secret, secret.hex().encode(), secret.decode("utf-8", "ignore").encode()):
        if form and form in source.encode():
            raise SystemExit("Internal error: the release secret is visible in the sealed module.")


def patch_source(source):
    """Replace the source-mode BUILD_SECRET assignment with the sealed one."""
    assignments = [n for n in ast.parse(source).body if isinstance(n, ast.Assign)
                   and any(isinstance(t, ast.Name) and t.id == "BUILD_SECRET" for t in n.targets)]
    if len(assignments) != 1:
        raise SystemExit("Expected exactly one BUILD_SECRET assignment.")
    node = assignments[0]
    lines = source.splitlines(keepends=True)
    lines[node.lineno - 1:node.end_lineno] = [
        "from vanguard_seal import unseal as _unseal_build_secret\n",
        "BUILD_SECRET = _unseal_build_secret()\n",
        "del _unseal_build_secret\n",
    ]
    return "".join(lines)


def check_rules(root):
    rules = root / "vanguard_rules.py"
    if not rules.is_file():
        raise SystemExit("vanguard_rules.py (the private detection rules) is missing. A release built "
                         "with the public placeholder rules would detect nothing, so the build stops here.")
    rules_text = rules.read_text(encoding="utf-8")
    edition = [n for n in ast.parse(rules_text).body if isinstance(n, ast.Assign)
               and any(isinstance(t, ast.Name) and t.id == "EDITION" for t in n.targets)]
    if len(edition) != 1 or ast.literal_eval(edition[0].value) != "full":
        raise SystemExit('vanguard_rules.py must contain EDITION = "full".')
    return rules_text


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def build_with_nuitka(root, tmp, client, name):
    """Compile to C, then to a native Windows exe. There is no Python bytecode in the result, so the
    tools that unpack and decompile a PyInstaller exe have nothing to work on. Needs a C compiler;
    Nuitka downloads a private MinGW/clang the first time when none is found."""
    for cmd in nuitka_commands(root, client, name):
        try:
            subprocess.run(cmd, cwd=tmp, check=True)
            return
        except subprocess.CalledProcessError:
            if "--lto=yes" in cmd:
                print("[!] Nuitka build failed with link-time optimization on; retrying without it...")
                continue
            raise


def nuitka_commands(root, client, name):
    """The Nuitka command to try, then the same without --lto (a fresh MinGW sometimes can't do LTO)."""
    dist = root / "dist"
    base = [sys.executable, "-m", "nuitka", "--onefile", "--standalone", "--assume-yes-for-downloads",
            "--windows-console-mode=disable", "--company-name=Vanguard", "--product-name=MHUR Vanguard",
            "--python-flag=-OO", "--remove-output",
            "--nofollow-import-to=vanguard_rules_example",
            "--nofollow-import-to=pytest,unittest,pdb,setuptools,pip,tkinter.test,test",
            "--include-module=vanguard_rules", "--include-module=vanguard_seal",
            "--enable-plugin=tk-inter", "--include-package=customtkinter",
            "--include-package-data=customtkinter", "--include-package-data=darkdetect",
            f"--output-filename={name}.exe", f"--output-dir={dist}"]
    tcl_dir, tk_dir = _tk_dirs()
    if tcl_dir:                    # newer Python installs keep Tcl/Tk where Nuitka doesn't look by itself
        base.append(f"--tcl-library-dir={tcl_dir}")
    if tk_dir:
        base.append(f"--tk-library-dir={tk_dir}")
    version = _version_tuple(root / "version_info.txt")
    if version:
        base += [f"--file-version={version}", f"--product-version={version}",
                 "--file-description=MHUR Vanguard tournament anti-cheat"]
    icon = root / "shield.ico"
    if icon.is_file():
        base += [f"--windows-icon-from-ico={icon}", f"--include-data-files={icon}=shield.ico"]
    return [base[:2] + ["--lto=yes"] + base[2:] + [str(client)], base + [str(client)]]


def build_with_pyinstaller(root, tmp, client, name):
    """Fallback packer. The exe holds Python bytecode, which public tools can unpack and decompile;
    only use this if Nuitka can't build on this PC (e.g. no C compiler and the download was blocked)."""
    cmd = [sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", "--onefile", "--windowed",
           "--name", name, "--collect-all", "customtkinter",
           "--hidden-import", "vanguard_rules", "--hidden-import", "vanguard_seal",
           "--exclude-module", "vanguard_rules_example",
           "--distpath", str(root / "dist"), "--workpath", str(tmp / "build"), "--specpath", str(tmp)]
    icon = root / "shield.ico"
    if icon.is_file():
        cmd += ["--icon", str(icon), "--add-data", str(icon) + ";."]
    version_info = root / "version_info.txt"
    if version_info.is_file():
        cmd += ["--version-file", str(version_info)]
    cmd.append(str(client))
    subprocess.run(cmd, cwd=tmp, check=True)


def _tk_dirs():
    """(Tcl library folder, Tk library folder) of the Python running this build, or (None, None)."""
    try:
        import tkinter
        tcl_dir = Path(tkinter.Tcl().eval("info library"))
    except Exception:
        return None, None
    if not tcl_dir.is_dir():
        return None, None
    tk_dir = None
    for cand in sorted(tcl_dir.parent.glob("tk*")):          # tk8.6 / tk9.0 next to tcl8.6 / tcl9.0
        if cand.is_dir() and (cand / "tk.tcl").is_file():
            tk_dir = cand
    return tcl_dir, tk_dir


def _version_tuple(version_info):
    """Pull '1.2.3.4' out of version_info.txt (filevers=(1,2,3,4)); '' if it isn't there."""
    if not version_info.is_file():
        return ""
    import re
    m = re.search(r"filevers=\((\d+),\s*(\d+),\s*(\d+),\s*(\d+)\)", version_info.read_text(encoding="utf-8", errors="ignore"))
    return ".".join(m.groups()) if m else ""


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--name", default="MHUR_Scanner", help="output executable name, without .exe")
    parser.add_argument("--new-secret", action="store_true",
                        help="replace the release secret in .env with a new random one before building")
    parser.add_argument("--packer", choices=("nuitka", "pyinstaller"), default="nuitka",
                        help="nuitka compiles to machine code (far harder to decompile); pyinstaller is the old fallback")
    args = parser.parse_args()
    if not args.name or any(c not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-" for c in args.name):
        parser.error("--name may contain only letters, digits, underscores and hyphens")
    if os.name != "nt":
        raise SystemExit("Build the Windows client on Windows.")
    root = Path(__file__).resolve().parent
    env_path = root / ".env"
    rules_text = check_rules(root)                     # check everything before touching .env
    if args.new_secret:
        write_env_secret(env_path, secrets.token_urlsafe(48))
        print(f"[+] New release secret saved in .env (ID {secret_id(read_env_secret(env_path))}).")
        print("    The server learns it when you run 'Release new scanner to Oracle.cmd'.")
    secret = (read_env_secret(env_path) or os.environ.get(SECRET_KEY, "")).encode("utf-8")
    if len(secret) < 32 or secret.startswith(b"CHANGE-ME"):
        raise SystemExit("Set a fresh VANGUARD_BUILD_SECRET of at least 32 bytes first.")

    seal = make_seal(secret)
    check_seal(seal, secret)
    source = patch_source((root / "MHUR_Scanner.py").read_text(encoding="utf-8"))
    dist = root / "dist"
    dist.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="vanguard-build-") as temp:
        tmp = Path(temp)
        client = tmp / "MHUR_Scanner.py"
        client.write_text(source, encoding="utf-8")
        (tmp / "vanguard_rules.py").write_text(rules_text, encoding="utf-8")   # bundled; the placeholder never is
        (tmp / "vanguard_seal.py").write_text(seal, encoding="utf-8")           # exists only for this build
        builder = build_with_nuitka if args.packer == "nuitka" else build_with_pyinstaller
        builder(root, tmp, client, args.name)
    exe = dist / f"{args.name}.exe"
    if not exe.is_file():
        raise SystemExit(f"The build finished but {exe} is missing. Scroll up for the compiler error.")
    record = {"exe": exe.name, "sha256": sha256_file(exe), "secret_id": secret_id(secret)}
    (root / "dist" / f"{args.name}.build.json").write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
    print(f"Built dist/{args.name}.exe")
    print(f"    SHA-256   {record['sha256']}")
    print(f"    secret ID {record['secret_id']}")


if __name__ == "__main__":
    main()
