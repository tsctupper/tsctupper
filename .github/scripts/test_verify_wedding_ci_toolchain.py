import copy
from pathlib import Path
import sys
import unittest
sys.path.insert(0, str(Path(__file__).resolve().parent))
from verify_wedding_ci_toolchain import verify, APPROVAL, EXPECTED_ADDITIONS, EXPECTED_REMOVALS, NO_CHANGES, REPO

BASE, HEAD, NORMALIZED = "1" * 40, "2" * 40, "3" * 40

def report_fixture():
    fields = ("category", "ecosystem", "name", "version_or_ref", "path", "kind", "owner")
    def rows(entries):
        result = [dict(zip(fields, row)) for row in sorted(entries)]
        for row in result:
            if row["name"] == "dpkg-deb":
                row["use_sites"] = [row["path"]]
        return result
    counts = dict.fromkeys(("runtime_direct", "runtime_resolved_placements", "native",
                           "vendored_cdn", "ci_actions_tools", "first_party_reuse"), 0)
    root = {"manifest":"package.json", "declarations":0}
    fixture = {"manifest": "tests/fixtures/browser-tools/package.json", "declarations": 1,
               "external_runtime_declarations": 0, "external_build_test_dev_declarations": 1,
               "first_party_declarations": 0, "resolved_placements_total": 1,
               "direct_resolved_placements": 1, "additional_transitive_placements": 0}
    baseline = {"counts":counts, "unknowns":0, "npm":[root], "unresolved_npm_scopes":[]}
    current = {"counts":dict(counts), "unknowns":0, "npm":[root,fixture], "unresolved_npm_scopes":[]}
    report = dict.fromkeys(NO_CHANGES, [])
    report.update(repository=REPO, baseline_sha=BASE, current_sha=NORMALIZED, exit_code=2, state="blocked_additions_or_unreviewed_changes",
                  critical_input_gaps={"baseline":[],"candidate":[]}, additions=rows(EXPECTED_ADDITIONS),
                  removed=rows(EXPECTED_REMOVALS), base=baseline, candidate=current)
    # Synthetic unit-test receipt, not real approval evidence.
    security = {"version":3, "changes":["synthetic-only"]}
    canonical = copy.deepcopy(report)
    canonical.pop("base")
    canonical.pop("candidate")
    canonical.update(current_sha=HEAD, base_counts=counts, candidate_counts=counts,
                     reviewed_npm_security_patch=security, npm_units={"projects":current["npm"], "additional_unknown_scopes":[]})
    for row in canonical["additions"] + canonical["removed"]:
        row["owner"] = "maintainer"
    return report, canonical, security

class TransitionTests(unittest.TestCase):
    def setUp(self):
        self.report, self.canonical, self.security = report_fixture()

    def check(self, receipt=APPROVAL):
        return verify(self.report, receipt, self.canonical, self.security, BASE, HEAD, NORMALIZED)

    def test_exact_test_only_report(self):
        self.assertTrue(self.check())

    def test_unapproved_receipt(self):
        for receipt in ({}, {"version": True, "transition": APPROVAL["transition"]}, {"version": 1, "transition": "other"}):
            with self.subTest(receipt=receipt), self.assertRaises(ValueError):
                self.check(receipt)

    def test_other_changes_fail_closed(self):
        for target in (self.report, self.canonical):
            for field in NO_CHANGES:
                with self.subTest(field=field), self.assertRaises(ValueError):
                    target[field] = ["unreviewed"]
                    try:
                        self.check()
                    finally:
                        target[field] = []

    def test_scope_or_pin_change(self):
        for field in ("version_or_ref", "path", "kind"):
            with self.subTest(field=field), self.assertRaises(ValueError):
                old = self.report["additions"][0][field]
                self.report["additions"][0][field] = "wrong"
                try:
                    self.check()
                finally:
                    self.report["additions"][0][field] = old

    def test_runtime_coverage_regression(self):
        self.report["candidate"]["counts"]["runtime_direct"] += 1
        with self.assertRaises(ValueError):
            self.check()

    def test_missing_or_added_tool(self):
        self.report["additions"].pop()
        with self.assertRaises(ValueError):
            self.check()

    def test_stale_canonical_report(self):
        self.canonical["current_sha"] = "4" * 40
        with self.assertRaises(ValueError):
            self.check()

    def test_missing_canonical_report(self):
        self.canonical = None
        with self.assertRaises(ValueError):
            self.check()

    def test_canonical_security_receipt_mismatch(self):
        self.canonical["reviewed_npm_security_patch"] = {"version":2}
        with self.assertRaises(ValueError):
            self.check()

if __name__ == "__main__":
    unittest.main()
