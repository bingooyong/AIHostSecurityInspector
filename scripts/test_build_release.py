"""Regression tests for dirty source identity and host-native selftests."""
from pathlib import Path
import os
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import build_release


class ReleaseContracts(unittest.TestCase):
    def test_deleted_and_untracked_sources_are_part_of_identity(self):
        with tempfile.TemporaryDirectory(prefix="hostsec-source-identity-") as directory:
            root = Path(directory)
            subprocess.run(["git", "init", "-q", str(root)], check=True)
            tracked = root / "tracked.go"
            tracked.write_text("package fixture\n")
            subprocess.run(["git", "add", "--", "tracked.go"], cwd=root, check=True)
            with patch.object(build_release, "ROOT", root):
                original = build_release.source_tree_hash()
                new = root / "new.go"
                new.write_text("package added\n")
                added = build_release.source_tree_hash()
                self.assertNotEqual(original, added)
                new.write_text("package changed\n")
                self.assertNotEqual(added, build_release.source_tree_hash())
                new.unlink()
                self.assertEqual(original, build_release.source_tree_hash())
                tracked.unlink()
                deleted = build_release.source_tree_hash()
                self.assertNotEqual(original, deleted)
                self.assertEqual(deleted, build_release.source_tree_hash())

    def test_cross_environment_does_not_change_native_target(self):
        host = (build_release.native_goos(), build_release.native_goarch())
        with patch.dict(os.environ, {"GOOS": "linux", "GOARCH": "386"}):
            self.assertEqual(host, (build_release.native_goos(), build_release.native_goarch()))


if __name__ == "__main__":
    unittest.main()
