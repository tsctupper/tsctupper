"""Offline security-pin fixtures using synthetic packages and Git objects."""

import base64
from copy import deepcopy
from hashlib import sha256, sha512
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from urllib.parse import urlunsplit

SCRIPTS = Path(__file__).resolve().parent
sys.path.insert(0, str(SCRIPTS))
from verify_npm_security_patch import normalized_commit, verify_transition


PACKAGE = "example-package"
LOCATION = f"node_modules/{PACKAGE}"
CHILD = "node_modules/example-child"


def json_bytes(value):
    return (json.dumps(value, indent=2) + "\n").encode()


def package_pin(package, version):
    integrity = base64.b64encode(sha512(f"{package}@{version}".encode()).digest()).decode()
    return {
        "version": version,
        "resolved": urlunsplit(("https", "registry.npmjs.org", f"/{package}/-/{package}-{version}.tgz", "", "")),
        "integrity": f"sha512-{integrity}",
    }


class SecurityPinTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.approval = Path(tmp.name) / "approval.json"
        self.repo = Path(tmp.name) / "repo"
        self.repo.mkdir()
        self.git("init", "--quiet")
        self.manifest = {"name": "example-project", "dependencies": {PACKAGE: "^1.0.0"}}
        self.before = {
            "name": "example-project",
            "lockfileVersion": 3,
            "requires": True,
            "packages": {
                "": self.manifest,
                LOCATION: {**package_pin(PACKAGE, "1.0.0"), "dependencies": {"example-child": "^2.0.0"}},
                CHILD: package_pin("example-child", "2.0.0"),
            },
        }
        self.after = deepcopy(self.before)
        self.after["packages"][LOCATION].update(package_pin(PACKAGE, "1.0.1"))
        (self.repo / "package.json").write_bytes(json_bytes(self.manifest))
        (self.repo / "package-lock.json").write_bytes(json_bytes(self.before))
        (self.repo / "old-note.md").write_text("Old note\n", encoding="utf-8")
        self.base = self.commit("Base fixture")

    def git(self, *args):
        return subprocess.check_output(
            ["git", "-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
             "-c", "core.hooksPath=/dev/null", "-C", str(self.repo), *args],
            stderr=subprocess.PIPE,
        )

    def commit(self, message):
        self.git("add", "--all")
        self.git("commit", "--no-gpg-sign", "--quiet", "--allow-empty", "-m", message)
        return self.git("rev-parse", "HEAD").decode().strip()

    def write_approval(self, **overrides):
        approval = {
            "version": 1,
            "advisory": "GHSA-2345-6789-cfgh",
            "package": PACKAGE,
            "location": LOCATION,
            "before": package_pin(PACKAGE, "1.0.0"),
            "after": package_pin(PACKAGE, "1.0.1"),
            "before_lock_sha256": sha256(json_bytes(self.before)).hexdigest(),
            "after_lock_sha256": sha256((self.repo / "package-lock.json").read_bytes()).hexdigest(),
            **overrides,
        }
        self.approval.write_bytes(json_bytes(approval))

    def candidate(self, **overrides):
        (self.repo / "package-lock.json").write_bytes(json_bytes(self.after))
        self.write_approval(**overrides)
        return self.commit("Candidate fixture")

    def compare(self, candidate, approval=False):
        args = [sys.executable, "-I", "-S", "-B", str(SCRIPTS / "compare_dependencies.py"),
                "example/repository", self.base, candidate]
        if approval:
            args.extend(("--npm-security-approval", str(self.approval)))
        run = subprocess.run(args, cwd=self.repo, capture_output=True, check=False)
        self.assertTrue(run.stdout, run.stderr.decode())
        return run.returncode, json.loads(run.stdout)

    def test_exact_transition_and_synthetic_projection(self):
        script = self.repo / "new\tscript.py"
        script.write_text("print('fixture')\n", encoding="utf-8")
        script.chmod(0o755)
        (self.repo / "old-note.md").unlink()
        candidate = self.candidate()
        original_refs = self.git("show-ref")
        original_index = self.git("ls-files", "-s", "-z")
        original_status = self.git("status", "--porcelain")
        normalized = normalized_commit(self.repo, self.base, candidate, self.approval)

        self.assertEqual(self.git("diff", "--name-only", "-z", candidate, normalized), b"package-lock.json\0")
        self.assertEqual(self.git("show", normalized + ":package-lock.json"), json_bytes(self.before))
        self.assertEqual(self.git("show-ref"), original_refs)
        self.assertEqual(self.git("ls-files", "-s", "-z"), original_index)
        self.assertEqual(self.git("status", "--porcelain"), original_status)
        default_code, default_result = self.compare(candidate)
        self.assertEqual(default_code, 2)
        self.assertEqual(len(default_result["changed_pins"]), 1)
        self.assertEqual(self.compare(normalized)[0], 0)
        verified_code, verified_result = self.compare(candidate, approval=True)
        self.assertEqual(verified_code, 0)
        self.assertEqual(verified_result["current_sha"], candidate)
        self.assertEqual(verified_result["changed_pins"], [])
        self.assertEqual(verified_result["reviewed_npm_security_patch"]["location"], LOCATION)

    def test_other_repo_changes_are_still_scanned(self):
        workflow = self.repo / ".github" / "workflows" / "fixture.yml"
        workflow.parent.mkdir(parents=True)
        workflow.write_text("jobs:\n  test:\n    steps:\n      - uses: vendor/action@v1\n", encoding="utf-8")
        (self.repo / "Gemfile.lock").write_text("Unsupported fixture metadata\n", encoding="utf-8")
        candidate = self.candidate()
        normalized = normalized_commit(self.repo, self.base, candidate, self.approval)
        for revision, approved in ((candidate, True), (normalized, False)):
            code, result = self.compare(revision, approval=approved)
            self.assertNotEqual(code, 0)
            self.assertTrue(any(entry["name"] == "vendor/action" for entry in result["additions"]))
            self.assertIn("Gemfile.lock", result["changed_unparsed_scopes"])

    def test_graph_or_metadata_change_fails_even_with_approved_digests(self):
        edits = (
            lambda lock: lock["packages"][LOCATION]["dependencies"].update({"example-child": "^3.0.0"}),
            lambda lock: lock["packages"][LOCATION].update({"hasInstallScript": True}),
            lambda lock: lock["packages"][LOCATION].update({"dev": False}),
            lambda lock: lock["packages"][CHILD].update(package_pin("example-child", "2.0.1")),
            lambda lock: lock["packages"].pop(CHILD),
            lambda lock: lock["packages"][""].update({"dependencies": {PACKAGE: "^1.0.1"}}),
            lambda lock: lock.update({"requires": 1}),
        )
        clean = deepcopy(self.after)
        for edit in edits:
            with self.subTest(edit=edit):
                self.after = deepcopy(clean)
                edit(self.after)
                candidate = self.candidate()
                with self.assertRaisesRegex(ValueError, "Another lock field"):
                    verify_transition(self.repo, self.base, candidate, self.approval)

    def test_wrong_lock_digest_registry_integrity_or_advisory_fails(self):
        cases = (
            ({"after_lock_sha256": "0" * 64}, "lock blobs"),
            ({"after": {**package_pin(PACKAGE, "1.0.1"), "resolved": "https://registry.example.invalid/sample.tgz"}},
             "canonical public npm registry"),
            ({"after": {**package_pin(PACKAGE, "1.0.1"), "integrity": "sha1-wrong"}}, "SHA-512"),
            ({"after": package_pin(PACKAGE, "2.0.0")}, "within one major"),
            ({"after": package_pin(PACKAGE, "1.0.0")}, "increasing"),
            ({"after": package_pin(PACKAGE, "1.0.2")}, "after lock record"),
            ({"advisory": "any-upgrade"}, "GitHub advisory"),
            ({"location": "node_modules/*"}, "lock package location"),
        )
        for overrides, pattern in cases:
            with self.subTest(overrides=overrides):
                candidate = self.candidate(**overrides)
                with self.assertRaisesRegex(ValueError, pattern):
                    verify_transition(self.repo, self.base, candidate, self.approval)

    def test_duplicate_approval_and_lock_members_fail(self):
        candidate = self.candidate()
        approval = self.approval.read_bytes().replace(b'"version": 1', b'"version": 1, "version": 1', 1)
        self.approval.write_bytes(approval)
        with self.assertRaisesRegex(ValueError, "Duplicate JSON member"):
            verify_transition(self.repo, self.base, candidate, self.approval)
        lock = self.repo / "package-lock.json"
        lock.write_bytes(lock.read_bytes().replace(b'"lockfileVersion": 3', b'"lockfileVersion": 3, "lockfileVersion": 3', 1))
        self.write_approval()
        candidate = self.commit("Duplicate lock member fixture")
        with self.assertRaisesRegex(ValueError, "Duplicate JSON member"):
            verify_transition(self.repo, self.base, candidate, self.approval)

    def test_root_manifest_and_shrinkwrap_cannot_change(self):
        (self.repo / "package.json").write_bytes(json_bytes({**self.manifest, "private": True}))
        candidate = self.candidate()
        with self.assertRaisesRegex(ValueError, "package.json must be present and unchanged"):
            verify_transition(self.repo, self.base, candidate, self.approval)
        (self.repo / "package.json").write_bytes(json_bytes(self.manifest))
        (self.repo / "npm-shrinkwrap.json").write_bytes(json_bytes(self.before))
        candidate = self.candidate()
        with self.assertRaisesRegex(ValueError, "shrinkwrap.json takes precedence"):
            verify_transition(self.repo, self.base, candidate, self.approval)

    def test_executable_lock_and_candidate_approval_fail(self):
        checkout_approval = self.repo / "candidate-approval.json"
        candidate = self.candidate()
        checkout_approval.write_bytes(self.approval.read_bytes())
        candidate = self.commit("Untrusted checkout approval fixture")
        with self.assertRaisesRegex(ValueError, "outside the candidate checkout"):
            verify_transition(self.repo, self.base, candidate, checkout_approval)
        (self.repo / "package-lock.json").chmod(0o755)
        candidate = self.commit("Executable lock fixture")
        with self.assertRaisesRegex(ValueError, "regular root package-lock.json"):
            verify_transition(self.repo, self.base, candidate, self.approval)

    def test_cli_rejects_repeated_approval_options(self):
        candidate = self.candidate()
        commands = (
            ("verify_npm_security_patch.py", "--approval",
             ["--repo", ".", "--base", self.base, "--candidate", candidate]),
            ("compare_dependencies.py", "--npm-security-approval", ["example/repository", self.base, candidate]),
        )
        for script, option, arguments in commands:
            with self.subTest(script=script):
                run = subprocess.run(
                    [sys.executable, "-I", "-S", "-B", str(SCRIPTS / script), *arguments,
                     option, "missing.json", option, str(self.approval)],
                    cwd=self.repo, capture_output=True, check=False,
                )
                self.assertNotEqual(run.returncode, 0)
                self.assertIn(b"exactly one", run.stderr)


    def multi_location_candidate(self):
        nested = CHILD + "/" + LOCATION
        self.before["packages"][nested] = package_pin(PACKAGE, "2.0.0")
        (self.repo / "package-lock.json").write_bytes(json_bytes(self.before))
        self.base = self.commit("Base with second placement")
        self.after = deepcopy(self.before)
        self.after["packages"][LOCATION].update(package_pin(PACKAGE, "1.0.1"))
        self.after["packages"][nested].update(package_pin(PACKAGE, "2.0.1"))
        (self.repo / "package-lock.json").write_bytes(json_bytes(self.after))
        approval = {
            "version": 2, "advisory": "GHSA-2345-6789-cfgh", "package": PACKAGE,
            "changes": [
                {"location": LOCATION, "before": package_pin(PACKAGE, "1.0.0"),
                 "after": package_pin(PACKAGE, "1.0.1")},
                {"location": nested, "before": package_pin(PACKAGE, "2.0.0"),
                 "after": package_pin(PACKAGE, "2.0.1")},
            ],
            "before_lock_sha256": sha256(json_bytes(self.before)).hexdigest(),
            "after_lock_sha256": sha256(json_bytes(self.after)).hexdigest(),
        }
        self.approval.write_bytes(json_bytes(approval))
        return self.commit("Two security pins"), approval

    def test_multi_location_exact_transition(self):
        candidate, approval = self.multi_location_candidate()
        verified, _, _ = verify_transition(self.repo, self.base, candidate, self.approval)
        self.assertEqual(verified, approval)
        normalized = normalized_commit(self.repo, self.base, candidate, self.approval)
        self.assertEqual(self.git("show", normalized + ":package-lock.json"), json_bytes(self.before))
        default_code, result = self.compare(candidate)
        self.assertEqual(default_code, 2)
        self.assertEqual(len(result["changed_pins"]), 2)
        self.assertEqual(self.compare(normalized)[0], 0)
        approved_code, result = self.compare(candidate, approval=True)
        self.assertEqual(approved_code, 0)
        self.assertEqual(result["changed_pins"], [])
        self.assertEqual(result["reviewed_npm_security_patch"], approval)

    def test_multi_location_rejects_duplicate_malformed_and_unreviewed_changes(self):
        candidate, approval = self.multi_location_candidate()
        variants = (
            ([*approval["changes"], approval["changes"][0]], "Duplicate reviewed lock location"),
            ([approval["changes"][0]], "2 to 64"),
            ([approval["changes"][0], {**approval["changes"][1], "location": "node_modules/elsewhere"}],
             "lock package location"),
            ([approval["changes"][0], {**approval["changes"][1], "extra": True}], "location fields"),
            ([approval["changes"][0], {**approval["changes"][1], "after": package_pin(PACKAGE, "2.0.2")}],
             "after lock record"),
        )
        for changes, pattern in variants:
            with self.subTest(pattern=pattern):
                self.approval.write_bytes(json_bytes({**approval, "changes": changes}))
                with self.assertRaisesRegex(ValueError, pattern):
                    verify_transition(self.repo, self.base, candidate, self.approval)
        self.after["packages"][CHILD].update(package_pin("example-child", "2.0.1"))
        (self.repo / "package-lock.json").write_bytes(json_bytes(self.after))
        self.approval.write_bytes(json_bytes({**approval, "after_lock_sha256": sha256(json_bytes(self.after)).hexdigest()}))
        candidate = self.commit("Unreviewed third pin")
        with self.assertRaisesRegex(ValueError, "Another lock field"):
            verify_transition(self.repo, self.base, candidate, self.approval)

    def test_multi_location_does_not_admit_unrelated_source_dependency(self):
        _, approval = self.multi_location_candidate()
        workflow = self.repo / ".github" / "workflows" / "fixture.yml"
        workflow.parent.mkdir(parents=True)
        workflow.write_text("jobs:\n  test:\n    steps:\n      - uses: vendor/action@v1\n", encoding="utf-8")
        candidate = self.commit("Unrelated action")
        self.approval.write_bytes(json_bytes(approval))
        normalized = normalized_commit(self.repo, self.base, candidate, self.approval)
        for revision, approved in ((candidate, True), (normalized, False)):
            code, result = self.compare(revision, approval=approved)
            self.assertNotEqual(code, 0)
            self.assertTrue(any(entry["name"] == "vendor/action" for entry in result["additions"]))


    def bundle_candidate(self):
        self.after["packages"][LOCATION]["dependencies"] = {"example-child": "^2.0.1"}
        self.after["packages"][CHILD].update(package_pin("example-child", "2.0.1"))
        (self.repo / "package-lock.json").write_bytes(json_bytes(self.after))
        advisory = "GHSA-2345-6789-cfgh"
        receipt = {
            "version": 3,
            "changes": [
                {"advisory": advisory, "package": PACKAGE, "location": LOCATION,
                 "before": package_pin(PACKAGE, "1.0.0"), "after": package_pin(PACKAGE, "1.0.1"),
                 "dependency_ranges": {"before": {"example-child": "^2.0.0"}, "after": {"example-child": "^2.0.1"}}},
                {"advisory": advisory, "package": "example-child", "location": CHILD,
                 "before": package_pin("example-child", "2.0.0"), "after": package_pin("example-child", "2.0.1")},
            ],
            "before_lock_sha256": sha256(json_bytes(self.before)).hexdigest(),
            "after_lock_sha256": sha256(json_bytes(self.after)).hexdigest(),
        }
        self.approval.write_bytes(json_bytes(receipt))
        return self.commit("Exact reviewed child pin and range"), receipt

    def test_security_bundle_qualifies_exact_existing_edges(self):
        candidate, receipt = self.bundle_candidate()
        reviewed, _, _ = verify_transition(self.repo, self.base, candidate, self.approval)
        self.assertEqual(reviewed, receipt)
        normalized = normalized_commit(self.repo, self.base, candidate, self.approval)
        self.assertEqual(self.git("show", normalized + ":package-lock.json"), json_bytes(self.before))
        self.assertEqual(self.compare(normalized)[0], 0)
        code, result = self.compare(candidate, approval=True)
        self.assertEqual(code, 0)
        self.assertEqual(result["changed_pins"], [])

    def test_security_bundle_rejects_widened_scope(self):
        candidate, receipt = self.bundle_candidate()
        for modify, pattern in (
            (lambda r: r["changes"][0]["dependency_ranges"]["after"].update({"unknown-child": "^1"}), "Dependency names"),
            (lambda r: r["changes"][0]["dependency_ranges"]["after"].update({"example-child": "^3"}), "ranges do not match"),
            (lambda r: r["changes"][1].update({"advisory": "GHSA-2345-6789-jmpq"}), "same explicitly reviewed"),
            (lambda r: r["changes"][0].pop("dependency_ranges"), "Another lock field"),
            (lambda r: r["changes"].append(r["changes"][0]), "Duplicate reviewed"),
        ):
            mutated = deepcopy(receipt)
            modify(mutated)
            self.approval.write_bytes(json_bytes(mutated))
            with self.subTest(pattern=pattern), self.assertRaisesRegex(ValueError, pattern):
                verify_transition(self.repo, self.base, candidate, self.approval)

if __name__ == "__main__":
    unittest.main()
