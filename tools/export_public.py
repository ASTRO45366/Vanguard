"""Build the public copy of Vanguard for GitHub - everything except the detection rules.

    python tools/export_public.py                # writes ..\\vanguard-public next to this folder
    python tools/export_public.py --out D:\\repo  # or into a folder you choose (e.g. your cloned repo)

What it does:
  1. Copies only the files on the PUBLIC list below. Anything not listed (the private rules,
     .env, the release scripts with the server address, builds, logs, notes) is never copied.
  2. Removes every test marked @full_rules_only (they contain real rule values).
  3. Searches every copied file for anything secret: each value from vanguard_rules.py, the
     values in .env, and the server address. If it finds one, it deletes the output and stops.
  4. Runs the public test suite against the placeholder rules.

The output folder is emptied first (a .git folder inside it is kept, so you can export straight
into your cloned GitHub repository and commit the changes).
"""
import argparse
import ast
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]

PUBLIC_FILES = [
    "MHUR_Scanner.py", "server.py", "vanguard_rules_example.py", "build_client.py",
    "gunicorn.conf.py", "requirements.txt", "requirements-client.txt", "version_info.txt",
    "shield.ico", ".env.example", "Build EXE.cmd", "Start Server.cmd",
    "assets/scanner.webp", "assets/dashboard.webp",
    "deploy/install-oracle.sh", "deploy/release-update.sh", "deploy/vanguard.service",
    "deploy/vanguard.env.example", "deploy/rotate_secret.py",
    "tools/export_public.py", "tools/build_hitbox_reference.py",
]
PUBLIC_TEST_DIR = "tests"
RENAMED = {"README.public.md": "README.md", "SECURITY.public.md": "SECURITY.md"}
NEVER = {"vanguard_rules.py", ".env", "secret.next", "vanguard_known_hosts", "release_to_oracle.py", "set_download.py"}            # double safety: refused even if added to a list above

PUBLIC_GITIGNORE = """# Private - never commit
vanguard_rules.py
.env
*.env
secret.next
secret.grace
*.env.*
!.env.example
!deploy/vanguard.env.example
.env.local
*.pem
*.key
*.pfx
*.p12
*.exe
*.pak
*.log
*.build.json
backup-*/
local-only/
tools/vanguard_known_hosts
tools/release_to_oracle.py
tools/set_download.py

# Build output
__pycache__/
*.pyc
.venv/
build/
dist/
release/
*.spec
"""

# Private rule values that are also ordinary words the public code needs for other reasons
# (program names, the game's own file names, file extensions). A hit on one of these is not a leak.
GENERIC = {
    "herovsgame", "my hero ultra rumble", "mhur", "~mods", ".exe", ".dll", ".sys", ".zip", ".rar", ".7z",
    "windows", "explorer", "explorer.exe", "steam", "discord", "chrome", "firefox", "brave", "notepad",
    "medal", "spotify", "teams", "slack", "telegram", "whatsapp", "code", "arc", "opera", "vlc",
    "svchost.exe", "csrss.exe", "lsass.exe", "winlogon.exe", "services.exe", "smss.exe", "wininit.exe",
    "taskhostw.exe", "dllhost.exe", "conhost.exe", "spoolsv.exe", "version.dll", "searchhost",
    "applicationframehost", "\\downloads\\", "\\desktop\\", "system volume information", "$recycle.bin",
    "obs project", "streamlabs", "xsplit", "valve corp", "discord inc", "nvidia corporation",
    "review", "hitbox", "system", "skill", "animation", "blueprint",
    "downloads", "desktop", "documents", "onedrive", "videos", "pictures", "music",
    ".venv", "venv", "__pycache__", "node_modules", "site-packages", ".cache", ".git",
    "cache", "mhur.exe", "herovsgame.exe",
}
MIN_LEN = 5


def private_values():
    """Every string/bytes value in vanguard_rules.py (and regex patterns), lowercased."""
    path = ROOT / "vanguard_rules.py"
    if not path.is_file():
        raise SystemExit("vanguard_rules.py not found: the leak check needs it to know what is secret.")
    values = set()
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Constant) and isinstance(node.value, (str, bytes)):
            v = node.value.decode("utf-8", "replace") if isinstance(node.value, bytes) else node.value
            values.add(v.lower())
    # hashes, regexes and labels: drop docstrings/comments-like long prose and generic words
    return {v for v in values if len(v) >= MIN_LEN and v not in GENERIC and "\n" not in v}


def env_values():
    out = set()
    for name in (".env",):
        p = ROOT / name
        if p.is_file():
            for line in p.read_text(encoding="utf-8-sig").splitlines():
                key, sep, value = line.strip().partition("=")
                value = value.strip().strip("\"'")
                if sep and not key.startswith("#") and len(value) >= 12 and not value.startswith("http"):
                    out.add(value.lower())
    return out


def server_addresses():
    out = set()
    for name in ("tools/release_to_oracle.py", "tools/vanguard_known_hosts"):
        p = ROOT / name
        if p.is_file():
            out |= set(re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", p.read_text(encoding="utf-8", errors="replace")))
    return out


def strip_private_tests(source):
    """Remove every function/class decorated with @full_rules_only."""
    tree = ast.parse(source)
    lines = source.splitlines(keepends=True)
    cut = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and any(
                isinstance(d, ast.Name) and d.id == "full_rules_only" for d in node.decorator_list):
            start = min(d.lineno for d in node.decorator_list) - 1
            cut.append((start, node.end_lineno))
    keep = [True] * len(lines)
    for s, e in cut:
        for i in range(s, e):
            keep[i] = False
    out = "".join(l for l, k in zip(lines, keep) if k)
    out = re.sub(r"\n{4,}", "\n\n\n", out)
    # a class left with only its docstring (or nothing) gets a harmless body
    tree2 = None
    try:
        tree2 = ast.parse(out)
    except SyntaxError:
        pass
    if tree2 is None:
        raise SystemExit("A test class was emptied completely; mark the whole class instead.")
    return out, len(cut)


def copy_public(out):
    copied = []
    for rel in PUBLIC_FILES:
        if Path(rel).name in NEVER:
            raise SystemExit(f"{rel} is private and must not be in PUBLIC_FILES.")
        src = ROOT / rel
        if not src.is_file():
            raise SystemExit(f"Missing public file: {rel}")
        dst = out / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)
        copied.append(dst)
    for src_name, dst_name in RENAMED.items():
        src = ROOT / src_name
        if not src.is_file():
            raise SystemExit(f"Missing {src_name}")
        shutil.copy2(src, out / dst_name)
        copied.append(out / dst_name)
    for name in ("LICENSE", "CONTRIBUTING.md"):
        src = ROOT / name
        if src.is_file():
            shutil.copy2(src, out / name)
            copied.append(out / name)
    removed = 0
    (out / PUBLIC_TEST_DIR).mkdir(exist_ok=True)
    for src in sorted((ROOT / PUBLIC_TEST_DIR).glob("*.py")):
        text, n = strip_private_tests(src.read_text(encoding="utf-8"))
        removed += n
        dst = out / PUBLIC_TEST_DIR / src.name
        dst.write_text(text, encoding="utf-8", newline="")
        copied.append(dst)
    (out / ".gitignore").write_text(PUBLIC_GITIGNORE, encoding="utf-8")
    copied.append(out / ".gitignore")
    return copied, removed


def leak_check(files):
    secrets_ = {v: "a private detection rule" for v in private_values()}
    secrets_.update({v: "a value from .env" for v in env_values()})
    secrets_.update({v: "the server's IP address" for v in server_addresses()})
    # A value that starts and ends with a letter or digit must appear as a whole word, so a rule like a
    # tool name isn't "found" inside an unrelated longer word (a Windows API name, say).
    patterns = {v: re.compile(("(?<![a-z0-9])" if v[0].isalnum() else "") + re.escape(v)
                              + ("(?![a-z0-9])" if v[-1].isalnum() else "")) for v in secrets_}
    hits = []
    for f in files:
        if f.suffix.lower() in (".ico", ".webp", ".png"):
            continue
        text = f.read_text(encoding="utf-8", errors="replace").lower()
        for v, what in secrets_.items():
            m = patterns[v].search(text)
            if m:
                line = text[:m.start()].count("\n") + 1
                hits.append(f"{f.name}:{line}: contains {what} (value withheld)")
    return hits, len(secrets_)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--out", default=str(ROOT.parent / "vanguard-public"))
    ap.add_argument("--skip-tests", action="store_true")
    args = ap.parse_args()
    out = Path(args.out).resolve()
    if out == ROOT or ROOT in out.parents:
        raise SystemExit("Choose an output folder outside the private project folder.")
    out.mkdir(parents=True, exist_ok=True)
    for child in out.iterdir():                      # keep .git so this can target a cloned repo
        if child.name == ".git":
            continue
        shutil.rmtree(child) if child.is_dir() else child.unlink()

    files, removed = copy_public(out)
    print(f"[+] Copied {len(files)} files, left out {removed} private-rules tests.")
    hits, checked = leak_check(files)
    if hits:
        for child in out.iterdir():
            if child.name != ".git":
                shutil.rmtree(child) if child.is_dir() else child.unlink()
        print("[-] LEAK CHECK FAILED - nothing was exported:")
        for h in hits:
            print("    " + h)
        raise SystemExit(1)
    print(f"[+] Leak check passed ({checked} secret values searched, none found).")
    for name in NEVER:
        assert not (out / name).exists()

    if not args.skip_tests:
        env = dict(os.environ)
        env.pop("VANGUARD_SAMPLES", None)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        r = subprocess.run([sys.executable, "-m", "unittest", "discover", "-s", "tests"], cwd=out, env=env)
        if r.returncode:
            raise SystemExit("[-] The public tests failed with the placeholder rules (see above).")
        print("[+] Public tests pass with the placeholder rules.")
    print(f"[+] Public copy ready: {out}")


if __name__ == "__main__":
    main()
