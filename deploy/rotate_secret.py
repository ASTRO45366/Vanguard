"""Switch the Vanguard server to a new release secret (run by release-update.sh on the VM, as root).

    python3 rotate_secret.py /etc/vanguard.env <file with the new secret> <grace seconds>

If the new secret is the one already in use, nothing changes. Otherwise the current secret
becomes VANGUARD_BUILD_SECRET_PREVIOUS and keeps working for <grace seconds> (so players who
still have the previous scanner can finish their tournament), and the new one becomes current.
A grace of 0 stops the previous scanner immediately (use it when someone faked a client).
Any older previous secret is dropped. The file is rewritten atomically and stays root-only.
"""
import os
import re
import sys
import time

CURRENT, PREVIOUS, UNTIL = "VANGUARD_BUILD_SECRET", "VANGUARD_BUILD_SECRET_PREVIOUS", "VANGUARD_PREVIOUS_SECRET_UNTIL"
VALID = re.compile(r"^[A-Za-z0-9_.~+/=-]{32,256}$")


def parse(lines):
    values = {}
    for line in lines:
        key, sep, value = line.strip().partition("=")
        if sep and not key.startswith("#"):
            values[key.strip()] = value.strip().strip("\"'")
    return values


def rotate(env_text, new_secret, grace_seconds, now=None):
    """-> (new env text, what happened). Raises ValueError on a bad secret."""
    now = time.time() if now is None else now
    new_secret = new_secret.strip()
    if not VALID.match(new_secret):
        raise ValueError("the new secret must be 32-256 characters of A-Z a-z 0-9 _ . ~ + / = -")
    lines = env_text.splitlines()
    old = parse(lines).get(CURRENT, "")
    if old == new_secret:
        return env_text, "unchanged"
    kept = [l for l in lines if l.strip().partition("=")[0].strip() not in (CURRENT, PREVIOUS, UNTIL)]
    out = [f"{CURRENT}={new_secret}"]
    if old and VALID.match(old) and grace_seconds > 0:
        out += [f"{PREVIOUS}={old}", f"{UNTIL}={int(now + grace_seconds)}"]
        what = f"rotated; the previous scanner keeps working for {grace_seconds // 3600} h"
    else:
        what = "rotated; the previous scanner stops working now"
    return "\n".join(out + kept) + "\n", what


def main():
    if len(sys.argv) != 4:
        raise SystemExit(__doc__)
    env_path, secret_path, grace = sys.argv[1], sys.argv[2], int(sys.argv[3])
    with open(env_path, encoding="utf-8") as f:
        env_text = f.read()
    with open(secret_path, encoding="utf-8") as f:
        new_secret = f.read()
    text, what = rotate(env_text, new_secret, max(0, grace))
    if text != env_text:
        tmp = env_path + ".next"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        os.replace(tmp, env_path)
        os.chmod(env_path, 0o600)
    print(f"[+] Release secret {what}.")


if __name__ == "__main__":
    main()
