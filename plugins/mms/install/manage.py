"""Selective installation of the native PRES/MMS pair and the MMS site policy."""
import argparse
import fcntl
import json
import os
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import traceback
from datetime import datetime
from pathlib import Path

from acceptance import Batch
from transaction import copy, manifest, policy, quiet, replace, rollback_source, write_json
from verify import Layout, MMS, Zeek, require

REPO = MMS.parents[1]


def git(*args):
    return subprocess.check_output(["git", "-C", REPO, *args], text=True).strip()


def inventory(zeek, directory):
    directory.mkdir()
    layout = zeek.system
    write_json(directory / "files.json", manifest({"plugins": layout.plugins, "site": layout.site,
                                                  "spicy": zeek.spicy}))
    with (directory / "environment.log").open("w") as log:
        print(zeek.prefix, zeek.version, layout, zeek.config("zeekpath"), file=log, flush=True)
        for cmd in ([zeek.binary, "--version"], [zeek.binary, "-NN"]):
            subprocess.run(cmd, env=zeek.env, cwd=directory, stdout=log, stderr=subprocess.STDOUT, check=True)
        if (zeek.bin / "zkg").is_file():
            subprocess.run([zeek.bin / "zkg", "list"], env=zeek.env, cwd=directory,
                           stdout=log, stderr=subprocess.STDOUT, check=True)
        else:
            print("zkg not installed", file=log)


def build(zeek, revision, jobs, scratch, log):
    source = scratch / "src"
    stage = scratch / "stage"
    source.mkdir()
    stage.mkdir()
    with (scratch / "source.tar").open("wb") as archive:
        subprocess.run(["git", "-C", REPO, "archive", revision, "plugins/pres", "plugins/mms"],
                       stdout=archive, check=True)
    subprocess.run(["tar", "--no-same-permissions", "-xf", scratch / "source.tar", "-C", source], check=True)
    # asn1c includes __FILE__ in legacy constraint diagnostics. Keep the same
    # source locations as a checkout build, not a per-install scratch path.
    env = zeek.env.copy()
    mapping = shlex.quote(f"-ffile-prefix-map={source}={REPO}")
    for variable in ("CFLAGS", "CXXFLAGS"):
        env[variable] = f"{env.get(variable, '')} {mapping}".strip()
    for name in ("pres", "mms"):
        folder = source / "plugins" / name
        for command in (["./configure", f"--with-bifcl={zeek.bin}/bifcl", f"--install-root={stage}"],
                        ["cmake", "--build", "build", "-j", str(jobs)],
                        ["tar", "--no-same-permissions", "-xzf", f"build/OSS_{name.upper()}.tgz", "-C", stage]):
            subprocess.run(command, cwd=folder, env=env, stdout=log, stderr=subprocess.STDOUT, check=True)
        (stage / ("OSS_" + name.upper()) / "REVISION").write_text(revision + "\n")
    copy(source / "plugins/mms/scripts", stage / "mms")
    copy(zeek.system.site / "local.zeek", stage / "local.zeek")
    policy(stage / "local.zeek")
    for path in stage.rglob("*"):
        require(not path.is_symlink(), f"Unexpected link in the staged package: {path}")
    return {name: stage / name for name in zeek.system.targets()}


def rehearse(zeek, source, scratch, work):
    isolated = Layout(scratch / "plugins", scratch / "site")
    copy(zeek.system.plugins, isolated.plugins)
    copy(zeek.system.site, isolated.site)
    targets = isolated.targets()
    original = manifest(targets)
    # Same transactions as --apply, including verification after each switch.
    first = work / "install"
    replace(targets, source, first, lambda: zeek.smoke(isolated, first / "smoke"))
    replace(targets, rollback_source(targets, first), work / "rollback",
            lambda: require(manifest(targets) == original, "Rehearsal restoration failed"))
    second = work / "reinstall"
    replace(targets, source, second, lambda: zeek.smoke(isolated, second / "smoke"))
    print("Isolated install / rollback / reinstall passed", flush=True)


def install(zeek, args, work):
    for tool in ("cmake", "cc", "c++", "git", "tar", "cp", "pgrep", "strace"):
        require(shutil.which(tool, path=zeek.env["PATH"]), f"Missing dependency: {tool}")
    require(os.access(zeek.bin / "bifcl", os.X_OK), f"Missing {zeek.bin}/bifcl")
    revision = git("rev-parse", "--verify", "--end-of-options", args.revision + "^{commit}")
    print(f"Building PRES and MMS at {revision} for Zeek {zeek.version}", flush=True)
    (work / "revision").write_text(revision + "\n")
    inventory(zeek, work / "initial")
    targets = zeek.system.targets()
    initial = manifest(targets)
    with tempfile.TemporaryDirectory(dir=work) as tmp, (work / "build.log").open("w") as log:
        scratch = Path(tmp)
        source = build(zeek, revision, args.jobs, scratch, log)
        write_json(work / "staged.json", manifest(source))
        rehearse(zeek, source, scratch, work)
        require(manifest(targets) == initial, "Installation changed while building")
        if not args.apply:
            print("Dry run passed. No changes to the Zeek installation.")
            return

        def check():
            zeek.smoke(zeek.system, work / "smoke")
            inventory(zeek, work / "installed")
            if args.replays:
                args.replays.run(zeek, args.jobs, work)

        replace(targets, source, work, check, preflight=quiet, expected_before=initial)


def rollback(zeek, args, work, backups):
    backup = args.backup.resolve(strict=True)
    require(backup.parent == backups and backup.name.startswith("install-"),
            f"Select an installation backup under {backups}")
    targets = zeek.system.targets()
    source = rollback_source(targets, backup)
    if not args.apply:
        print("Backup and current installation verified. Use --apply to restore.")
        return
    (work / "source").write_text(str(backup) + "\n")
    replace(targets, source, work, lambda: inventory(zeek, work / "restored"), preflight=quiet,
            expected_before=json.loads((backup / "after.json").read_text()))


def interrupted(signum, frame):
    raise InterruptedError(f"Received signal {signum}")


def main(action):
    os.umask(0o022)
    for sig in (signal.SIGHUP, signal.SIGTERM):
        signal.signal(sig, interrupted)
    parser = argparse.ArgumentParser(prog=action + "-plugins.sh")
    parser.add_argument("--prefix", type=Path, help="Zeek prefix (defaults to zeek-config --prefix)")
    if action != "verify":
        mode = parser.add_mutually_exclusive_group()
        mode.add_argument("--apply", action="store_true", help="switch the live installation")
        mode.add_argument("--dry-run", action="store_true", help="leave the installation untouched (default)")
    if action == "rollback":
        parser.add_argument("--backup", type=Path, required=True)
    else:
        parser.add_argument("--jobs", type=int, default=4)
        parser.add_argument("--replays", type=Path, help="validate 140 + 25 pinned captures and compare system Zeek with Suricata EVE")
    if action == "install":
        parser.add_argument("--revision", default="HEAD", help="Git commit to build, ignoring working-tree edits")
    args = parser.parse_args()
    if action != "rollback" and args.jobs < 1:
        parser.error("--jobs must be positive")
    if action == "install" and args.replays and not args.apply:
        parser.error("--replays requires --apply or verify-plugins.sh")
    prefix = args.prefix or Path(subprocess.check_output(["zeek-config", "--prefix"], text=True).strip())
    zeek = Zeek(prefix)
    modifying = action != "verify" and args.apply
    backups = zeek.prefix / "var/backups/mms-plugins"
    lock = os.open(zeek.prefix, os.O_DIRECTORY)
    fcntl.flock(lock, (fcntl.LOCK_EX if modifying else fcntl.LOCK_SH) | fcntl.LOCK_NB)
    if modifying:
        require(backups.resolve() == backups, "Backup directory cannot be a symlink")
        backups.mkdir(parents=True, mode=0o700, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d-%H%M%S")
    work = Path(tempfile.mkdtemp(prefix=f"{action}-{stamp}-", dir=backups if modifying else None))
    print(f"Evidence: {work}", flush=True)
    try:
        if action != "rollback" and args.replays:
            # Reject an incomplete batch before building or moving a live component.
            args.replays = Batch(args.replays.resolve())
        if action == "install":
            install(zeek, args, work)
        elif action == "rollback":
            rollback(zeek, args, work, backups)
        else:
            zeek.smoke(zeek.system, work / "smoke")
            if args.replays:
                args.replays.run(zeek, args.jobs, work)
    except BaseException:
        (work / "failure.log").write_text(traceback.format_exc())
        raise
    finally:
        os.close(lock)


if __name__ == "__main__":
    try:
        main(sys.argv.pop(1))
    except (OSError, ValueError, RuntimeError, subprocess.CalledProcessError) as exc:
        sys.exit(str(exc))
