"""Exercise the same four switches as the installer without writing to Zeek."""
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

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

    def test_partial_switch(self):
        rename = Path.rename

        def fail(path, dest):
            if dest == self.targets["OSS_MMS"] and path.parent.name.startswith("pending-"):
                raise OSError("switch failed")
            return rename(path, dest)

        with patch.object(Path, "rename", fail), self.assertRaisesRegex(OSError, "switch failed"):
            self.install()
        self.assertEqual(manifest(self.targets), self.original)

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
