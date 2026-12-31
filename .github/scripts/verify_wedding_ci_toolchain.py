"""Independently reviewed, exact wedding test-toolchain transition only.

Validate output from the pinned inherited Wedding comparison of the security-
normalized candidate. This is not an alternate dependency scanner. The trusted
consumer must first verify the owner-controlled receipt's exact repository, base,
candidate tree and publisher; verify the root npm security bundle separately; and
feed the real scanner report, not a candidate-supplied report.
"""
import argparse
import json
import re
import sys

CATEGORY = "build_test_dev_direct"
DRIVER_SCOPE = "tests/fixtures/browser-tools/"
NATIVE = "tests/fixtures/member-backend/native_tools.py"
OWNER = "Wedding Planner & Website"
REPO = "tsctupper/wedding-planner"

def identity(row):
    return tuple(row.get(key) for key in (
        "category", "ecosystem", "name", "version_or_ref", "path", "kind", "owner"
    ))

EXPECTED_ADDITIONS = {
    (CATEGORY, "npm", "playwright-core", "1.65.1", DRIVER_SCOPE + "package.json", "devDependencies", OWNER),
    ("build_test_dev_resolved_placements", "npm", "playwright-core", "1.65.1", DRIVER_SCOPE + "package-lock.json:node_modules/playwright-core", "locked_installation", OWNER),
    ("hosted_services", "service", "github", "operating", NATIVE, "source_endpoint", OWNER),
    ("hosted_services", "service", "npm", "operating", DRIVER_SCOPE + "package-lock.json", "source_endpoint", OWNER),
    ("operating_tools", "executable", "dpkg-deb", "operational prerequisite", NATIVE, "source_ci_build_test", OWNER),
}
EXPECTED_REMOVALS = {
    ("operating_tools", "executable", "docker", "operational prerequisite",
     "tests/fixtures/member-backend/backend.py", "source_ci_build_test", OWNER),
}
NO_CHANGES = (
    "relocated_declarations", "existing_package_reuse", "requirements_removal_only",
    "requirements_coverage_regressions", "changed_pins", "npm_coverage_regressions",
    "new_unknowns", "changed_unparsed_scopes",
)
APPROVAL = {"version": 1, "transition": "wedding-native-member-test-v1"}

def unique_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("Duplicate JSON field")
        result[key] = value
    return result

def load(path):
    with open(path, encoding="utf-8") as source:
        return json.load(source, object_pairs_hook=unique_keys)

def verify(report, receipt, canonical, security, base, candidate, normalized):
    if receipt != APPROVAL or type(receipt.get("version")) is not int:
        raise ValueError("No exact independently approved native test-tool transition")
    if (report.get("repository") != REPO or report.get("exit_code") != 2
            or report.get("state") != "blocked_additions_or_unreviewed_changes"
            or report.get("critical_input_gaps") != {"baseline": [], "candidate": []}):
        raise ValueError("Unexpected repository or scanner state")
    for field in NO_CHANGES:
        if report.get(field) != []:
            raise ValueError(f"Unreviewed dependency change or absent field: {field}")
    for field, expected in (("additions", EXPECTED_ADDITIONS), ("removed", EXPECTED_REMOVALS)):
        rows = report.get(field)
        if not isinstance(rows, list) or len(rows) != len(expected) or set(map(identity, rows)) != expected:
            raise ValueError(f"Unexpected toolchain {field}")
    for row in report["additions"]:
        if row["name"] == "dpkg-deb" and row.get("use_sites") != [NATIVE]:
            raise ValueError("Extractor may be used only in the reviewed native fixture")
    # A separate fixture lock must not add anything to the application lock scope.
    old, new = report["base"], report["candidate"]
    for key in ("runtime_direct", "runtime_resolved_placements", "native", "vendored_cdn", "ci_actions_tools", "first_party_reuse"):
        if old["counts"][key] != new["counts"][key]:
            raise ValueError(f"Unreviewed category change: {key}")
    if old["unresolved_npm_scopes"] or new["unresolved_npm_scopes"]:
        raise ValueError("Unresolved npm scope")
    root = [item for item in new["npm"] if item["manifest"] == "package.json"]
    if root != old["npm"]:
        raise ValueError("Application manifest coverage changed")
    test = [item for item in new["npm"] if item["manifest"] == DRIVER_SCOPE + "package.json"]
    expected = {"manifest": DRIVER_SCOPE + "package.json", "declarations": 1,
                "external_runtime_declarations": 0, "external_build_test_dev_declarations": 1,
                "first_party_declarations": 0, "resolved_placements_total": 1,
                "direct_resolved_placements": 1, "additional_transitive_placements": 0}
    if test != [expected] or len(new["npm"]) != 2:
        raise ValueError("Fixture declaration or resolved dependency coverage differs")
    if new["unknowns"] > old["unknowns"]:
        raise ValueError("Unknown provenance increased")
    if canonical is None:
        raise ValueError("Canonical comparison proof is required")
    if canonical is not None:
        if (not all(isinstance(sha, str) and re.fullmatch(r"[0-9a-f]{40}", sha)
                for sha in (base, candidate, normalized)) or len({base, candidate, normalized}) != 3
                or report.get("baseline_sha") != base or report.get("current_sha") != normalized
                or canonical.get("current_sha") != candidate):
            raise ValueError("Comparison reports do not bind the exact revision pair")
        if (canonical.get("repository") != REPO or canonical.get("state") != report["state"]
                or canonical.get("exit_code") != 2 or canonical.get("critical_input_gaps") != report["critical_input_gaps"]
                or canonical.get("baseline_sha") != report.get("baseline_sha")
                or canonical.get("reviewed_npm_security_patch") != security):
            raise ValueError("Canonical report does not prove the reviewed actual security transition")
        for field in NO_CHANGES:
            if canonical.get(field) != []:
                raise ValueError(f"Canonical report shows an unreviewed change: {field}")
        for field, expected in (("additions", EXPECTED_ADDITIONS), ("removed", EXPECTED_REMOVALS)):
            rows = canonical.get(field)
            if (not isinstance(rows, list) or len(rows) != len(expected)
                    or set(map(identity, rows)) != {entry[:-1] + ("maintainer",) for entry in expected}):
                raise ValueError(f"Canonical scanner found different {field}")
        if (canonical.get("base_counts") != old["counts"]
                or canonical.get("candidate_counts") != new["counts"]
                or canonical.get("npm_units", {}).get("projects") != new["npm"]
                or canonical.get("npm_units", {}).get("additional_unknown_scopes") != []):
            raise ValueError("Canonical scanner inventory differs from the inherited comparison")
    return True

def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--report", required=True)
    parser.add_argument("--approval", required=True)
    parser.add_argument("--canonical-report", required=True)
    parser.add_argument("--security-approval", required=True)
    parser.add_argument("--base", required=True)
    parser.add_argument("--candidate", required=True)
    parser.add_argument("--normalized", required=True)
    args = parser.parse_args()
    try:
        verify(load(args.report), load(args.approval), load(args.canonical_report), load(args.security_approval), args.base, args.candidate, args.normalized)
    except (ValueError, KeyError, TypeError, OSError) as error:
        print(f"Unreviewed toolchain transition: {error}", file=sys.stderr)
        return 2
    print("Exact reviewed test-only native toolchain substitution verified.")
    return 0

if __name__ == "__main__":
    sys.exit(main())
