"""Replace complete plugin trees. Backups and pending moves stay outside Zeek's search path."""
import json
import os
import shutil
import signal
import stat
import subprocess
import tempfile
from contextlib import contextmanager
from pathlib import Path

from verify import require, sha

BLOCK = '''# BEGIN managed MMS logs
@if ( getenv("MMS_DEVELOPMENT") != "1" )
@load ./packages/mms
@endif
# END managed MMS logs
'''


def policy(path):
    require(path.is_file() and not path.is_symlink(), f"Expected a regular policy: {path}")
    text = path.read_text()
    if "managed MMS logs" in text:
        require(text.count("managed MMS logs") == 2 and BLOCK in text,
                f"Modified MMS block in {path}")
    else:
        with path.open("a") as stream:
            stream.write("\n" + BLOCK)


def write_json(path, value):
    path.write_text(json.dumps(value, sort_keys=True, indent=2) + "\n")


def manifest(paths):
    entries = {}

    def visit(key, path):
        info = path.lstat()
        entry = dict(mode=stat.filemode(info.st_mode), uid=info.st_uid, gid=info.st_gid)
        entries[key] = entry
        if path.is_symlink():
            entry["link"] = os.readlink(path)
        elif path.is_file():
            entry["sha256"] = sha(path)
        elif path.is_dir():
            for child in path.iterdir():
                visit(key + "/" + child.name, child)
        else:
            raise RuntimeError(f"Unsupported file: {path}")

    for name, path in paths.items():
        if os.path.lexists(path):
            visit(name, path)
        else:
            entries[name] = None
    return entries


def copy(source, destination):
    require(not os.path.lexists(destination), f"Destination already exists: {destination}")
    if os.path.lexists(source):
        subprocess.run(["cp", "-a", "--", source, destination], check=True)


def under(root, targets):
    return {name: root / name for name in targets}


def save(targets, work):
    before = manifest(targets)
    (work / "backup").mkdir()
    for name, path in targets.items():
        copy(path, work / "backup" / name)
    write_json(work / "before.json", before)
    require(manifest(under(work / "backup", targets)) == before, "Backup integrity check failed")
    return before


def rollback_source(targets, backup):
    source = under(backup / "backup", targets)
    require(manifest(source) == json.loads((backup / "before.json").read_text()),
            "Backup missing or corrupt")
    require(manifest(targets) == json.loads((backup / "after.json").read_text()),
            "Installation changed since this backup. Check local edits before rollback.")
    return source


def quiet():
    result = subprocess.run(["pgrep", "-ax", "zeek"], capture_output=True, text=True)
    require(result.returncode == 1, f"Cannot confirm idle Zeek, switch deferred: {result.stdout}{result.stderr}")


def replace(targets, source, work, check, *, preflight=None):
    """Prepare everything first. Move the originals back on any partial failure."""
    work.mkdir(exist_ok=True)
    before = save(targets, work)
    desired = manifest(source)
    pending = Path(tempfile.mkdtemp(dir=work, prefix="pending-"))
    old = pending / "original"
    old.mkdir()
    for name, target in targets.items():
        require(target.parent.stat().st_dev == pending.stat().st_dev,
                f"Different filesystem for {target} and {pending}")
        copy(source[name], pending / name)
    require(manifest(under(pending, targets)) == desired, "Staged copy mismatch")
    require(manifest(targets) == before, "Target changed during backup")
    if preflight:
        preflight()

    moved = []
    try:
        with defer_signals():
            for name, target in targets.items():
                if os.path.lexists(target):
                    target.rename(old / name)
                moved.append(name)
                if os.path.lexists(pending / name):
                    (pending / name).rename(target)
        check()
        after = manifest(targets)
        require(after == desired, "Installed files differ from stage")
        write_json(work / "after.json", after)
    except BaseException:
        with defer_signals():
            for name in reversed(moved):
                target = targets[name]
                if os.path.lexists(target):
                    target.rename(pending / name)
                if os.path.lexists(old / name):
                    (old / name).rename(target)
            restored = manifest(targets)
            write_json(work / "restored.json", restored)
            require(restored == before, f"Recovery incomplete. Check {pending} and {work}/backup")
            shutil.rmtree(pending)
            print(f"Restored and verified the original files: {work}", flush=True)
        raise
    shutil.rmtree(pending)


@contextmanager
def defer_signals():
    # A signal must not interrupt the gap between renaming and recording a move.
    previous = signal.pthread_sigmask(signal.SIG_BLOCK, {signal.SIGHUP, signal.SIGINT, signal.SIGTERM})
    try:
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, previous)
