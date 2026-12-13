#!/usr/bin/env python3
"""
noxy updater.

Copy the release zip (noxy-<version>.zip) into the noxy folder, next to noxy.py, then run:

    python3 update-code.py              install the newest noxy-*.zip found in this folder
    python3 update-code.py --dry-run    show what would change, change nothing
    python3 update-code.py --yes        don't ask for confirmation
    python3 update-code.py other.zip    use a specific zip

What it does:
  1. Accepts only application files (noxy.py, update-code.py, README.md, LICENSE, SHA256SUMS, backend/noxy/*.py,
     frontend/..., docs/*.md, hardening/*.py, tests/*.py). Anything else, symlinks and oversized files: refused.
  2. Verifies every file against the SHA256SUMS inside the zip. One mismatch and nothing is installed.
  3. Shows the old and new version and every file that changes.
  4. Copies the files it replaces or retires to .previous-versions/<time>-v<old>/ so you can roll back.
  5. Replaces each file atomically, then restarts the noxy user service if it was running.

Your data folder (database, exports, backups, config) is never touched. Standard library only.
It never downloads anything.
"""
import argparse
import hashlib
import os
import re
import shutil
import subprocess
import sys
import zipfile
from datetime import datetime, timezone

ROOT = os.path.dirname(os.path.abspath(__file__))
PREFIX = "noxy/"
ALLOWED = re.compile(
    r"^(README\.md|LICENSE|update-code\.py|noxy\.py|SHA256SUMS|backend/noxy/\w+\.py|frontend/index\.html|"
    r"frontend/assets/css/[\w.-]+\.css|frontend/assets/js/[\w.-]+\.js|frontend/assets/fonts/[\w.-]+\.(woff2|txt)|"
    r"frontend/assets/img/[\w.-]+\.(svg|png|ico)|docs/[\w.-]+\.md|hardening/\w+\.py|tests/\w+\.py)$")
MANAGED = ("backend/noxy", "frontend/assets/css", "frontend/assets/js", "frontend/assets/fonts", "frontend/assets/img",
           "docs", "hardening", "tests")
MAX_FILE = 20 * 1024 * 1024


def say(msg=""):
    print(msg, flush=True)


def version_of(files):
    m = re.search(rb'VERSION\s*=\s*"([0-9][0-9A-Za-z.\-]*)"', files.get("backend/noxy/__init__.py") or b"")
    return m.group(1).decode() if m else "unknown"


def read(path):
    with open(path, "rb") as f:
        return f.read()


def find_zip(arg):
    if arg:
        return os.path.abspath(arg)
    cands = [os.path.join(ROOT, f) for f in os.listdir(ROOT) if re.fullmatch(r"noxy-[\w.\-]+\.zip", f)]
    if not cands:
        sys.exit(f"No release zip found. Copy noxy-<version>.zip into {ROOT} and run this again.")
    if len(cands) > 1:
        say(f"Found {len(cands)} release zips; using the newest.")
    return max(cands, key=os.path.getmtime)


def read_release(path):
    if not zipfile.is_zipfile(path):
        sys.exit(f"{path} is not a zip file.")
    files = {}
    with zipfile.ZipFile(path) as z:
        for info in z.infolist():
            name = info.filename.replace("\\", "/")
            if info.is_dir():
                continue
            rel = name[len(PREFIX):] if name.startswith(PREFIX) else name
            if not ALLOWED.match(rel) or ".." in rel.split("/"):
                sys.exit(f"Refusing this zip: unexpected file '{name}'.")
            if (info.external_attr >> 16) & 0o170000 == 0o120000:
                sys.exit(f"Refusing this zip: '{name}' is a symlink.")
            if info.file_size > MAX_FILE:
                sys.exit(f"Refusing this zip: '{name}' is unexpectedly large.")
            files[rel] = z.read(info)
    for must in ("noxy.py", "backend/noxy/__init__.py", "frontend/index.html", "SHA256SUMS"):
        if must not in files:
            sys.exit(f"Refusing this zip: it has no {must}, so it isn't a complete noxy release.")
    sums = {}
    for line in files["SHA256SUMS"].decode("utf-8", "replace").splitlines():
        m = re.fullmatch(r"([0-9a-f]{64})\s+\*?(\S+)", line.strip())
        if m:
            sums[m.group(2)] = m.group(1)
    for rel, data in files.items():
        if rel == "SHA256SUMS":
            continue
        if sums.get(rel) != hashlib.sha256(data).hexdigest():
            sys.exit(f"Refusing this zip: {rel} does not match SHA256SUMS (damaged or altered). Nothing was changed.")
    missing = set(sums) - set(files)
    if missing:
        sys.exit(f"Refusing this zip: SHA256SUMS lists files that are missing: {', '.join(sorted(missing))}")
    return files


def write_atomic(path, data):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".updating"
    with open(tmp, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    if path.endswith(".py") and os.path.basename(path) in ("noxy.py", "update-code.py"):
        os.chmod(tmp, 0o755)
    os.replace(tmp, path)


def service_active():
    try:
        p = subprocess.run(["systemctl", "--user", "is-active", "noxy.service"], capture_output=True, text=True, timeout=10)
        return p.stdout.strip() == "active"
    except (OSError, subprocess.TimeoutExpired):
        return False


def main():
    ap = argparse.ArgumentParser(description="Update noxy in place, keeping your data")
    ap.add_argument("zip", nargs="?", help="release zip (default: the newest noxy-*.zip in this folder)")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--yes", "-y", action="store_true")
    a = ap.parse_args()
    if os.geteuid() == 0:
        sys.exit("Run the updater as your own account, not with sudo.")

    zpath = find_zip(a.zip)
    new = read_release(zpath)
    current = {rel: read(os.path.join(ROOT, *rel.split("/"))) for rel in new
               if os.path.isfile(os.path.join(ROOT, *rel.split("/")))}
    if "backend/noxy/__init__.py" not in current and os.path.isfile(os.path.join(ROOT, "backend/noxy/__init__.py")):
        current["backend/noxy/__init__.py"] = read(os.path.join(ROOT, "backend/noxy/__init__.py"))
    old_version = version_of(current)
    stale = []
    for d in MANAGED:
        full = os.path.join(ROOT, *d.split("/"))
        if os.path.isdir(full):
            for f in sorted(os.listdir(full)):
                rel = f"{d}/{f}"
                if os.path.isfile(os.path.join(full, f)) and rel not in new and ALLOWED.match(rel):
                    stale.append(rel)
    changes = [rel for rel in sorted(new) if new[rel] != current.get(rel)]
    say(f"Release:   {zpath}  (SHA256SUMS verified)")
    say(f"Folder:    {ROOT}")
    say(f"Version:   {old_version}  ->  {version_of(new)}")
    if not changes and not stale:
        say("Already up to date. Nothing to do.")
        return
    for rel in changes:
        say(f"  {'new' if rel not in current else 'changed':8} {rel}")
    for rel in stale:
        say(f"  retire   {rel}  (no longer part of noxy)")
    say("  Your data folder (database, exports, backups, config) is not touched.")
    if a.dry_run:
        say("Dry run: no changes made.")
        return
    if not a.yes and input("Apply this update? [y/N] ").strip().lower() not in ("y", "yes"):
        say("Cancelled. Nothing changed.")
        return

    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    keep = os.path.join(ROOT, ".previous-versions", f"{stamp}-v{old_version}")
    os.makedirs(keep, exist_ok=True)
    for rel in changes:
        if rel in current:
            dst = os.path.join(keep, *rel.split("/"))
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copy2(os.path.join(ROOT, *rel.split("/")), dst)
    for rel in stale:
        dst = os.path.join(keep, *rel.split("/"))
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        shutil.move(os.path.join(ROOT, *rel.split("/")), dst)
    for rel in changes:
        write_atomic(os.path.join(ROOT, *rel.split("/")), new[rel])
    if os.path.dirname(zpath) == ROOT:
        shutil.move(zpath, os.path.join(keep, "installed-" + os.path.basename(zpath)))
    say(f"\nUpdated to {version_of(new)}. Replaced files are kept in {keep}")
    if service_active():
        subprocess.run(["systemctl", "--user", "restart", "noxy.service"], timeout=30)
        say("noxy service restarted. Refresh the page in your browser.")
    else:
        say("NEXT: if noxy runs in a terminal, stop it (Ctrl+C) and start it again; then refresh the page.")


if __name__ == "__main__":
    main()
