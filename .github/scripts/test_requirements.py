"""Verify dependency admission when a project retires its last Python package."""

import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

CHECKER = Path(__file__).with_name("compare_dependencies.py")
PIN = "# Generated lock\nexample==1.0 " + chr(92) + "\n    --hash=sha256:" + "a" * 64 + "\n"


class RequirementsTests(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.repo = Path(directory.name)
        self.lock = self.repo / "requirements.txt"
        self.git("init", "-q")
        self.lock.write_text(PIN, encoding="ascii")
        self.before = self.commit()

    def git(self, *args):
        return subprocess.check_output(
            [
                "git",
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=fixture@example.invalid",
                "-c",
                "core.hooksPath=/dev/null",
                *args,
            ],
            cwd=self.repo,
            text=True,
        ).strip()

    def commit(self):
        self.git("add", "-A")
        self.git("commit", "-qm", "Fixture", "--no-gpg-sign")
        return self.git("rev-parse", "HEAD")

    def check(self, expected, base=None):
        result = subprocess.run(
            [
                sys.executable,
                "-I",
                "-S",
                "-B",
                str(CHECKER),
                "example/project",
                base or self.before,
                self.commit(),
            ],
            cwd=self.repo,
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, expected, result.stdout + result.stderr)
        return json.loads(result.stdout)

    def test_final_removal_keeps_an_explicit_empty_lock(self):
        self.lock.write_bytes(b"")
        comparison = self.check(0)
        self.assertEqual(comparison["requirements_removal_only"], ["requirements.txt"])
        self.assertEqual([item["name"] for item in comparison["removed"]], ["example"])
        empty = self.git("rev-parse", "HEAD")
        self.lock.write_text(PIN, encoding="ascii")
        self.assertTrue(self.check(2, empty)["additions"])

    def test_missing_lock_loses_coverage(self):
        self.lock.unlink()
        self.assertEqual(self.check(2)["requirements_coverage_regressions"], ["requirements.txt"])

    def test_unparsed_replacement_loses_coverage(self):
        self.lock.write_text("-r another.txt\n", encoding="ascii")
        self.assertEqual(self.check(2)["requirements_coverage_regressions"], ["requirements.txt"])

    def test_unrelated_import_still_fails(self):
        self.lock.write_bytes(b"")
        (self.repo / "tool.py").write_text("import example_extra\n", encoding="ascii")
        self.assertTrue(self.check(2)["additions"])


if __name__ == "__main__":
    unittest.main()
