"""Compare two Git trees using the scanner installed beside this trusted script."""

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

# CI extracts both modules into its own temporary directory before starting Python in isolated mode.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from dependency_inventory import compare, scan_repo

FIRST_PARTY = {}


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("repository")
    parser.add_argument("base_sha")
    parser.add_argument("candidate_sha")
    parser.add_argument(
        "--npm-security-approval",
        type=Path,
        action="append",
        help="Exact reviewed JSON from the trusted consumer, outside the candidate change.",
    )
    args = parser.parse_args()
    approvals = args.npm_security_approval or []
    if len(approvals) > 1:
        parser.error("Supply exactly one --npm-security-approval file when using a reviewed patch.")
    try:
        reviewed = None
        if approvals:
            from verify_npm_security_patch import verify_transition

            # Both the verifier and the actual inventory resolve the same Git history.
            os.environ["GIT_NO_REPLACE_OBJECTS"] = "1"
            reviewed, _, _ = verify_transition(
                Path("."), args.base_sha, args.candidate_sha, approvals[0]
            )
        baseline, candidate = [
            scan_repo(".", sha, args.repository, "maintainer", first_party_packages=FIRST_PARTY)
            for sha in (args.base_sha, args.candidate_sha)
        ]
        result = compare(baseline, candidate, reviewed_npm_pin=reviewed)
        if reviewed is not None:
            result["reviewed_npm_security_patch"] = reviewed
        retained_packages = {
            item["name"] for item in candidate["dependencies"] if item["ecosystem"] == "npm"
        }
        lost_proof = (
            baseline.get("first_party_provenance", {}).keys()
            - candidate.get("first_party_provenance", {}).keys()
        )
        if lost_proof & retained_packages:
            result.update(
                state="first_party_provenance_changed",
                exit_code=2,
                packages_requiring_review=sorted(lost_proof & retained_packages),
            )
        result["candidate_counts"] = candidate["category_counts"]
        result["base_counts"] = baseline["category_counts"]
        result["npm_units"] = candidate.get("npm_units")
        result["provenance"] = "UNKNOWN"
    except (
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        OSError,
        subprocess.CalledProcessError,
        RecursionError,
    ) as error:
        result = {"state": "unknown", "reason": str(error), "exit_code": 3}
    print(json.dumps(result, indent=2))
    return result["exit_code"]


if __name__ == "__main__":
    sys.exit(main())
