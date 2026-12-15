"""Exercise the same four switches as the installer without writing to Zeek."""
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import transaction
from transaction import BLOCK, manifest, policy, quiet, replace, rollback_source
from verify import Layout, Zeek


class Installation(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.work = self.root / "install"
        self.live = Layout(self.root / "plugins", self.root / "site")
        self.targets = self.live.targets()
        self.source = {name: self.root / "new" / name for name in self.targets}
        for name, target in self.targets.items():
            target.parent.mkdir(parents=True, exist_ok=True)
            source = self.source[name]
            if name == "local.zeek":
                target.write_text("@load packages\n")
                source.write_text(target.read_text())
                policy(source)
            else:
                source.mkdir(parents=True)
                (source / "version").write_text("current")
                if name != "mms":
                    target.mkdir()
                    (target / "stale").write_text("old")
                    (target / "stale").chmod(0o640)
                    (target / "link").symlink_to("stale")
        self.original = manifest(self.targets)

    def install(self, check=lambda: None):
        replace(self.targets, self.source, self.work, check)

    def test_repeat_and_restore(self):
        self.install()
        policy(self.targets["local.zeek"])
        self.assertEqual(self.targets["local.zeek"].read_text(), "@load packages\n\n" + BLOCK)
        replace(self.targets, self.source, self.root / "again", lambda: None)
        self.assertEqual(manifest(self.targets), manifest(self.source))
        replace(self.targets, rollback_source(self.targets, self.work), self.root / "restore", lambda: None)
        self.assertEqual(manifest(self.targets), self.original)

    def test_failed_acceptance(self):
        def fail():
            self.assertEqual(manifest(self.targets), manifest(self.source))
            raise RuntimeError("bad smoke test")

        with self.assertRaisesRegex(RuntimeError, "bad smoke test"):
            self.install(fail)
        self.assertEqual(manifest(self.targets), self.original)
        self.assertEqual((self.work / "before.json").read_bytes(), (self.work / "restored.json").read_bytes())

    def test_site_edit_survives_automatic_rollback(self):
        site = self.targets["local.zeek"]

        def edit():
            site.write_text("# changed by operator\n")

        with self.assertRaisesRegex(RuntimeError, "conflict"):
            self.install(edit)
        self.assertEqual(site.read_text(), "# changed by operator\n")
        self.assertEqual((self.work / "backup/local.zeek").read_text(), "@load packages\n")
        self.assertEqual(list(json.loads((self.work / "conflicts.json").read_text())), ["local.zeek"])
        self.assertFalse((self.work / "restored.json").exists())
        self.assertFalse(self.targets["mms"].exists())
        self.assertTrue((self.targets["OSS_MMS"] / "link").is_symlink())

    def test_concurrent_tree_edit_and_deletion_on_failed_check(self):
        def fail():
            (self.targets["OSS_MMS"] / "version").write_text("operator")
            self.targets["local.zeek"].unlink()
            raise ValueError("failed acceptance")

        with self.assertRaisesRegex(RuntimeError, "conflict") as error:
            self.install(fail)
        self.assertIsInstance(error.exception.__cause__, ValueError)
        self.assertEqual((self.targets["OSS_MMS"] / "version").read_text(), "operator")
        self.assertFalse(self.targets["local.zeek"].exists())
        self.assertEqual(set(json.loads((self.work / "conflicts.json").read_text())),
                         {"OSS_MMS", "local.zeek"})
        self.assertTrue((self.targets["OSS_PRES"] / "stale").exists())

    def test_edit_before_first_move_is_not_overwritten(self):
        def edit():
            self.targets["local.zeek"].write_text("operator")
        with self.assertRaisesRegex(RuntimeError, "changed"):
            replace(self.targets, self.source, self.work, lambda: None, preflight=edit)
        self.assertEqual(self.targets["local.zeek"].read_text(), "operator")
        self.assertFalse(self.targets["mms"].exists())

    def test_missing_noreplace_fails_before_any_switch(self):
        with patch.object(transaction, "move_new", side_effect=OSError("unsupported")):
            with self.assertRaisesRegex(OSError, "unsupported"):
                self.install()
        self.assertEqual(manifest(self.targets), self.original)

    def test_unsupported_file_cannot_prevent_restoring_other_components(self):
        def edit():
            os.mkfifo(self.targets["mms"] / "pipe")

        with self.assertRaisesRegex(RuntimeError, "conflict"):
            self.install(edit)
        self.assertTrue((self.targets["mms"] / "pipe").is_fifo())
        self.assertTrue((self.targets["OSS_MMS"] / "stale").exists())
        self.assertIn("mms", json.loads((self.work / "conflicts.json").read_text()))

    def test_partial_switch(self):
        rename = transaction.move_new

        def fail(path, dest):
            if dest == self.targets["OSS_MMS"] and path.parent.name.startswith("pending-"):
                raise OSError("switch failed")
            return rename(path, dest)

        with patch.object(transaction, "move_new", fail), self.assertRaisesRegex(OSError, "switch failed"):
            self.install()
        self.assertEqual(manifest(self.targets), self.original)

    def test_new_file_wins_race_during_recovery(self):
        move = transaction.move_new
        site = self.targets["local.zeek"]

        def race(source, destination):
            if destination == site and source.parent.name == "original":
                site.write_text("concurrent replacement")
            move(source, destination)

        with patch.object(transaction, "move_new", race), self.assertRaisesRegex(RuntimeError, "conflict"):
            self.install(lambda: self.fail("trigger rollback"))
        self.assertEqual(site.read_text(), "concurrent replacement")
        self.assertFalse(self.targets["mms"].exists())

    def test_open_handle_write_to_detached_target_is_preserved(self):
        site = self.targets["local.zeek"]
        move = transaction.move_new

        def fail():
            self.handle = site.open("a")
            self.addCleanup(self.handle.close)
            raise ValueError("trigger recovery")

        def race(source, destination):
            if destination == site and source.parent.name == "original":
                self.handle.write("# later edit\n")
                self.handle.flush()
            move(source, destination)

        with patch.object(transaction, "move_new", race), self.assertRaisesRegex(RuntimeError, "conflict"):
            self.install(fail)
        self.assertEqual(site.read_text(), "@load packages\n")
        self.assertIn("# later edit", next(self.work.glob("pending-*/local.zeek")).read_text())

    def test_changed_original_kept_when_open_handle_writes(self):
        site = self.targets["local.zeek"]
        with site.open("a") as handle:
            def edit():
                handle.write("# later edit\n")
                handle.flush()
            with self.assertRaisesRegex(RuntimeError, "conflict"):
                self.install(edit)
        self.assertEqual(site.read_text(), "@load packages\n# later edit\n")

    def test_drift_and_corrupt_backup(self):
        self.install()
        self.targets["local.zeek"].write_text("# site edit\n")
        with self.assertRaisesRegex(RuntimeError, "changed since"):
            rollback_source(self.targets, self.work)
        (self.work / "backup/OSS_MMS/stale").unlink()
        with self.assertRaisesRegex(RuntimeError, "corrupt"):
            rollback_source(self.targets, self.work)

    def test_active_capture(self):
        with patch("transaction.subprocess.run") as run:
            run.return_value.returncode = 0
            with self.assertRaisesRegex(RuntimeError, "deferred"):
                quiet()

    def test_missing_dependency_and_clean_env(self):
        with self.assertRaises(FileNotFoundError):
            Zeek(self.root)
        with patch.dict(os.environ, {"MMS_DEVELOPMENT": "1", "ZEEK_PLUGIN_PATH": "/checkout",
                                     "ZEEKPATH": "/checkout", "ZEEK_SPICY_MODULE_PATH": "/checkout"}):
            with patch.object(Zeek, "config", side_effect=["9.0.1", str(self.root),
                                                           str(self.live.plugins), str(self.live.site), str(self.root)]):
                zeek = Zeek(self.root)
            self.assertFalse(any(k.startswith(("ZEEK", "MMS_")) for k in zeek.environment(self.live)))


if __name__ == "__main__":
    unittest.main()
