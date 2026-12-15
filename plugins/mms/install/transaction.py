"""Replace complete plugin trees. Backups and pending moves stay outside Zeek's search path."""
import ctypes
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


def move_new(source, destination):
    # Linux renameat2(RENAME_NOREPLACE) also protects directories and symlinks.
    # A check-then-rename would clobber a file created between those operations.
    at_fdcwd, noreplace = -100, 1
    rename = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
    require(rename is not None, "Linux renameat2 is required for safe installation")
    rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint)
    if rename(at_fdcwd, os.fsencode(source), at_fdcwd, os.fsencode(destination), noreplace):
        err = ctypes.get_errno()
        raise OSError(err, os.strerror(err), str(destination))


def component(entries, name):
    return {k: v for k, v in entries.items() if k == name or k.startswith(name + "/")}


def recover(targets, moved, before, pending, work):
    """Undo only our own writes. Keep both versions when a concurrent writer wins."""
    conflicts = {}
    old = pending / "original"
    for name in reversed(moved):
        target = targets[name]
        expected = moved[name]
        try:
            if manifest({name: target}) != expected:
                conflicts[name] = "changed during validation"
                continue
            if expected[name] is not None:
                # Detach and recheck to catch edits between inspection and rename.
                target.rename(pending / name)
                if manifest({name: pending / name}) != expected:
                    move_new(pending / name, target)
                    conflicts[name] = "changed during rollback"
                    continue
            if os.path.lexists(old / name):
                move_new(old / name, target)
        except (OSError, RuntimeError) as error:
            conflicts[name] = str(error)

    restored = {}
    for name, target in targets.items():
        try:
            current = manifest({name: target})
            restored.update(current)
            if current != component(before, name):
                conflicts.setdefault(name, "differs from the pre-installation manifest")
            if name in moved and moved[name][name] is not None and os.path.lexists(pending / name):
                # A writer can still hold an open descriptor after the detach.
                if manifest({name: pending / name}) != moved[name]:
                    conflicts.setdefault(name, "detached file changed during rollback")
        except (OSError, RuntimeError) as error:
            conflicts[name] = str(error)
    if conflicts:
        write_json(work / "conflicts.json", conflicts)
        write_json(work / "recovery.json", restored)
        raise RuntimeError(f"Rollback conflict: {', '.join(conflicts)}. "
                           f"Check {work}/conflicts.json, {work}/backup and {pending}")
    write_json(work / "restored.json", restored)
    shutil.rmtree(pending)
    print(f"Restored and verified the original files: {work}", flush=True)


def replace(targets, source, work, check, *, preflight=None, expected_before=None):
    """Stage all components, then switch with conflict-aware recovery."""
    work.mkdir(exist_ok=True)
    before = save(targets, work)
    if expected_before is not None:
        require(before == expected_before, "Target changed before backup")
    desired = manifest(source)
    pending = Path(tempfile.mkdtemp(dir=work, prefix="pending-"))
    old = pending / "original"
    # Check libc, kernel and filesystem support before moving any live file.
    (pending / "probe").mkdir()
    move_new(pending / "probe", old)
    for name, target in targets.items():
        require(target.parent.stat().st_dev == pending.stat().st_dev,
                f"Different filesystem for {target} and {pending}")
        copy(source[name], pending / name)
    require(manifest(under(pending, targets)) == desired, "Staged copy mismatch")
    if preflight:
        preflight()

    require(manifest(targets) == before, "Target changed before switch")
    moved = {}
    try:
        with defer_signals():
            for name, target in targets.items():
                if before[name] is not None:
                    target.rename(old / name)
                moved[name] = {name: None}
                require(manifest({name: old / name}) == component(before, name),
                        f"{name} changed before switch")
                if desired[name] is not None:
                    move_new(pending / name, target)
                    moved[name] = component(desired, name)
        check()
        after = manifest(targets)
        require(after == desired, "Installed files differ from stage")
        require(manifest(under(old, targets)) == before, "Originals changed during validation")
        write_json(work / "after.json", after)
    except BaseException as cause:
        with defer_signals():
            try:
                recover(targets, moved, before, pending, work)
            except RuntimeError as error:
                raise error from cause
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
