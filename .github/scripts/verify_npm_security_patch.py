"""Verify an externally reviewed root npm lock security update between Git commits."""

import argparse
import base64
import json
import os
import re
import subprocess
import sys
from hashlib import sha256
from pathlib import Path
from urllib.parse import urlunsplit

LOCK = b"package-lock.json"
MANIFEST = b"package.json"
FIELDS = {"version", "resolved", "integrity"}
APPROVAL_FIELDS = {
    "version",
    "advisory",
    "package",
    "location",
    "before",
    "after",
    "before_lock_sha256",
    "after_lock_sha256",
}
PACKAGE = r"(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*"
SEMVER = r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
MAX_LOCK_BYTES = 2_000_000  # The dependency inventory scans lock blobs up to this size.


def require(condition, message):
    if not condition:
        raise ValueError(message)


def read_json(raw):
    def unique_keys(pairs):
        obj = dict(pairs)
        require(len(obj) == len(pairs), "Duplicate JSON member.")
        return obj

    def reject_number(_value):
        raise ValueError("Only integer JSON numbers are supported.")

    obj = json.loads(
        raw.decode("utf-8"),
        object_pairs_hook=unique_keys,
        parse_float=reject_number,
        parse_constant=reject_number,
    )
    require(isinstance(obj, dict), "Expected a JSON object.")
    return obj


def pattern(regex, value):
    return isinstance(value, str) and re.fullmatch(regex, value)


def valid_integrity(value):
    if not pattern(r"sha512-[A-Za-z0-9+/]{86}==", value):
        return False
    encoded = value.removeprefix("sha512-")
    decoded = base64.b64decode(encoded, validate=True)
    return len(decoded) == 64 and base64.b64encode(decoded).decode("ascii") == encoded


def check_single_approval(approval):
    require(approval.keys() == APPROVAL_FIELDS, "Unrecognized approval fields.")
    require(
        type(approval["version"]) is int and approval["version"] == 1,
        "Unsupported approval version.",
    )
    require(
        pattern(
            r"GHSA-(?:[23456789cfghjmpqrvwx]{4}-){2}[23456789cfghjmpqrvwx]{4}", approval["advisory"]
        ),
        "Expected a reviewed GitHub advisory identifier.",
    )
    package = approval["package"]
    require(pattern(PACKAGE, package), "Invalid npm package name.")
    require(
        pattern(
            rf"(?:node_modules/{PACKAGE}/)*node_modules/{re.escape(package)}", approval["location"]
        ),
        "Invalid npm lock package location.",
    )
    versions = []
    for field in ("before", "after"):
        pin = approval[field]
        require(
            isinstance(pin, dict) and pin.keys() == FIELDS, "Invalid reviewed package pin fields."
        )
        version = pattern(SEMVER, pin["version"])
        require(version, "Expected a stable numeric npm version.")
        versions.append(tuple(map(int, version.groups())))
        basename = package.rsplit("/", 1)[-1]
        archive = f"/{package}/-/{basename}-{pin['version']}.tgz"
        # Compare the canonical URI as data without contacting the registry.
        url = urlunsplit(("https", "registry.npmjs.org", archive, "", ""))
        require(pin["resolved"] == url, "Expected the canonical public npm registry tarball URL.")
        require(valid_integrity(pin["integrity"]), "Expected canonical SHA-512 npm integrity.")
        require(
            pattern(r"[0-9a-f]{64}", approval[f"{field}_lock_sha256"]),
            "Expected an exact lock blob SHA-256.",
        )
    require(
        versions[0][0] == versions[1][0] and versions[0] < versions[1],
        "Expected an increasing version within one major.",
    )
    require(
        approval["before"]["integrity"] != approval["after"]["integrity"],
        "The old and new tarballs must have distinct integrity digests.",
    )


def check_approval(approval):
    """Return validated single-location pins, retaining strict legacy receipt support."""
    require(isinstance(approval, dict), "Expected an approval object.")
    if type(approval.get("version")) is int and approval["version"] == 1:
        check_single_approval(approval)
        return [approval]
    if type(approval.get("version")) is int and approval["version"] == 3:
        return check_bundle_approval(approval)
    require(
        type(approval.get("version")) is int and approval["version"] == 2,
        "Unsupported approval version.",
    )
    require(
        approval.keys() == {"version", "advisory", "package", "changes",
                            "before_lock_sha256", "after_lock_sha256"},
        "Unrecognized multi-location approval fields.",
    )
    changes = approval["changes"]
    require(isinstance(changes, list) and 2 <= len(changes) <= 64,
            "Expected 2 to 64 individually reviewed lock locations.")
    pins = []
    seen = set()
    for change in changes:
        require(isinstance(change, dict) and change.keys() == {"location", "before", "after"},
                "Unrecognized reviewed location fields.")
        pin = {"version": 1, "advisory": approval["advisory"], "package": approval["package"],
               "before_lock_sha256": approval["before_lock_sha256"],
               "after_lock_sha256": approval["after_lock_sha256"], **change}
        check_single_approval(pin)
        require(pin["location"] not in seen, "Duplicate reviewed lock location.")
        seen.add(pin["location"])
        pins.append(pin)
    return pins



def check_bundle_approval(approval):
    """Exact security maintenance pins and explicitly reviewed existing-edge range changes."""
    require(approval.keys() == {"version", "changes", "before_lock_sha256", "after_lock_sha256"},
            "Unrecognized security bundle fields.")
    changes = approval["changes"]
    require(isinstance(changes, list) and 2 <= len(changes) <= 64,
            "Expected 2 to 64 individually reviewed lock locations.")
    pins, seen = [], set()
    for change in changes:
        fields = {"advisory", "package", "location", "before", "after"}
        require(isinstance(change, dict) and change.keys() in
                (fields, fields | {"dependency_ranges"}),
                "Unrecognized security bundle location fields.")
        pin = {"version": 1, "before_lock_sha256": approval["before_lock_sha256"],
               "after_lock_sha256": approval["after_lock_sha256"],
               **{key: change[key] for key in fields}}
        check_single_approval(pin)
        require(pin["location"] not in seen, "Duplicate reviewed lock location.")
        seen.add(pin["location"])
        if "dependency_ranges" in change:
            ranges = change["dependency_ranges"]
            require(isinstance(ranges, dict) and ranges.keys() == {"before", "after"},
                    "Expected reviewed before/after dependency ranges.")
            require(all(isinstance(ranges[side], dict) for side in ("before", "after")),
                    "Expected complete reviewed dependency maps.")
            require(ranges["before"].keys() == ranges["after"].keys()
                    and ranges["before"] != ranges["after"],
                    "Dependency names must stay unchanged and ranges must actually change.")
            require(all(pattern(PACKAGE, name) and isinstance(value, str) and value
                        and len(value) <= 256 and all(c.isascii() and c.isprintable() for c in value)
                        for side in ("before", "after") for name, value in ranges[side].items()),
                    "Invalid reviewed dependency range.")
            pin["dependency_ranges"] = ranges
        pins.append(pin)
    return pins


def caret_minimum(value):
    match = pattern(r"\^([1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", value)
    require(match, "Reviewed dependency range must be a stable positive-major caret minimum.")
    return tuple(map(int, match.groups()))


def existing_resolution(packages, location, name):
    """Find the nearest existing npm installation for a normal dependency."""
    parts = location.split("/node_modules/")
    for count in range(len(parts), 0, -1):
        directory = "/node_modules/".join(parts[:count])
        candidate = directory + "/node_modules/" + name
        if candidate in packages:
            return candidate
    root = "node_modules/" + name
    require(root in packages, "Reviewed dependency range has no existing installation.")
    return root



def git(repo, *args, input_bytes=None, extra_env=None):
    env = dict(os.environ, GIT_NO_REPLACE_OBJECTS="1")
    if extra_env is not None:
        env.update(extra_env)
    return subprocess.run(
        ["git", "--no-replace-objects", "-C", str(repo), *args],
        input=input_bytes,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        env=env,
        check=True,
    ).stdout


def root_tree(repo, commit):
    entries = git(repo, "ls-tree", "--full-tree", "-z", commit).split(b"\0")[:-1]
    tree = {entry.split(b"\t", 1)[1]: entry for entry in entries}
    require(len(tree) == len(entries), "Duplicate Git tree entry.")
    return tree


def lock_blob(repo, tree):
    entry = tree.get(LOCK, b"")
    require(entry.startswith(b"100644 blob "), "Expected a regular root package-lock.json.")
    oid = entry.split(b"\t", 1)[0].split()[2].decode("ascii")
    size = int(git(repo, "cat-file", "-s", oid))
    require(0 < size <= MAX_LOCK_BYTES, "The root npm lock exceeds supported scan size.")
    return git(repo, "cat-file", "blob", oid)


def package_record(lock, approval, field):
    require(
        type(lock.get("lockfileVersion")) is int and lock["lockfileVersion"] == 3,
        "Expected npm lockfileVersion 3.",
    )
    packages = lock.get("packages")
    require(
        isinstance(packages, dict) and isinstance(packages.get(""), dict),
        "Missing root npm lock metadata.",
    )
    record = packages.get(approval["location"])
    require(isinstance(record, dict), "The reviewed npm lock location is missing.")
    require(
        record.get("name", approval["package"]) == approval["package"] and "link" not in record,
        "Expected the named package at a locked installation, without aliases or links.",
    )
    require(
        all(record.get(key) == value for key, value in approval[field].items()),
        f"The {field} lock record does not match approval.",
    )
    return record


def verify_transition(repo, base, candidate, approval_path):
    """Read exact Git objects and independently prove the approved lock-only projection."""
    require(
        base != candidate and all(pattern(r"[0-9a-f]{40}", sha) for sha in (base, candidate)),
        "Expected two distinct full Git commit SHAs.",
    )
    require(
        git(repo, "rev-parse", "--is-shallow-repository").strip() == b"false",
        "Full Git history is required.",
    )
    for sha in (base, candidate):
        require(
            git(repo, "cat-file", "-t", sha).strip() == b"commit", "Expected a Git commit object."
        )
    git(repo, "merge-base", "--is-ancestor", base, candidate)

    worktree = Path(os.fsdecode(git(repo, "rev-parse", "--show-toplevel").rstrip(b"\n"))).resolve()
    require(
        not approval_path.absolute().is_relative_to(worktree)
        and not approval_path.resolve().is_relative_to(worktree),
        "Approval must be supplied outside the candidate checkout.",
    )
    approval = read_json(approval_path.read_bytes())
    pins = check_approval(approval)
    base_tree = root_tree(repo, base)
    candidate_tree = root_tree(repo, candidate)
    manifest = base_tree.get(MANIFEST, b"")
    require(
        manifest.startswith(b"100644 blob ") and manifest == candidate_tree.get(MANIFEST),
        "The root package.json must be present and unchanged.",
    )
    require(
        all(b"npm-shrinkwrap.json" not in tree for tree in (base_tree, candidate_tree)),
        "Root npm-shrinkwrap.json takes precedence over the reviewed lock.",
    )

    before_bytes = lock_blob(repo, base_tree)
    after_bytes = lock_blob(repo, candidate_tree)
    require(
        sha256(before_bytes).hexdigest() == approval["before_lock_sha256"]
        and sha256(after_bytes).hexdigest() == approval["after_lock_sha256"],
        "The lock blobs do not match the independently reviewed SHA-256 digests.",
    )
    before = read_json(before_bytes)
    after = read_json(after_bytes)
    reviewed = {pin["location"]: pin for pin in pins}
    # Validate actual candidate ranges and child placements before restoring any pins.
    for pin in pins:
        old_record = package_record(before, pin, "before")
        new_record = package_record(after, pin, "after")
        if "dependency_ranges" in pin:
            ranges = pin["dependency_ranges"]
            require(old_record.get("dependencies") == ranges["before"]
                    and new_record.get("dependencies") == ranges["after"],
                    "The before/after dependency ranges do not match approval.")
            for name in ranges["before"]:
                if ranges["before"][name] != ranges["after"][name]:
                    old_child = existing_resolution(before["packages"], pin["location"], name)
                    new_child = existing_resolution(after["packages"], pin["location"], name)
                    require(old_child == new_child and old_child in reviewed
                            and reviewed[old_child]["package"] == name
                            and reviewed[old_child]["advisory"] == pin["advisory"],
                            "A changed range requires the same explicitly reviewed existing child placement.")
                    minima = [caret_minimum(ranges[side][name]) for side in ("before", "after")]
                    require(minima[0][0] == minima[1][0] and minima[0] < minima[1],
                            "A reviewed caret minimum must rise within the same major.")
                    for side, minimum in zip(("before", "after"), minima):
                        version = tuple(map(int, reviewed[old_child][side]["version"].split(".")))
                        require(version[0] == minimum[0] and version >= minimum,
                                "The reviewed child version must satisfy each reviewed caret range.")
    for pin in pins:
        record = after["packages"][pin["location"]]
        record.update(pin["before"])
        if "dependency_ranges" in pin:
            record["dependencies"] = pin["dependency_ranges"]["before"]
    canonical = {"sort_keys": True, "separators": (",", ":"), "allow_nan": False}
    require(
        json.dumps(before, **canonical) == json.dumps(after, **canonical),
        "Another lock field, location or dependency edge changed.",
    )
    return approval, base_tree[LOCK], candidate_tree


def normalized_commit(repo, base, candidate, approval_path):
    _, base_lock, candidate_tree = verify_transition(repo, base, candidate, approval_path)
    candidate_tree[LOCK] = base_lock
    synthetic_tree = git(
        repo, "mktree", "-z", input_bytes=b"\0".join(candidate_tree.values()) + b"\0"
    )
    identity = {
        "GIT_AUTHOR_NAME": "Dependency policy",
        "GIT_AUTHOR_EMAIL": "dependency-policy@example.invalid",
        "GIT_AUTHOR_DATE": "2000-01-01T00:00:00Z",
        "GIT_COMMITTER_NAME": "Dependency policy",
        "GIT_COMMITTER_EMAIL": "dependency-policy@example.invalid",
        "GIT_COMMITTER_DATE": "2000-01-01T00:00:00Z",
    }
    return (
        git(
            repo,
            "commit-tree",
            "--no-gpg-sign",
            synthetic_tree.strip().decode("ascii"),
            "-p",
            candidate,
            input_bytes=b"Synthetic dependency policy comparison view\n",
            extra_env=identity,
        )
        .strip()
        .decode("ascii")
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--repo", required=True, type=Path)
    parser.add_argument("--base", required=True)
    parser.add_argument("--candidate", required=True)
    parser.add_argument(
        "--approval",
        required=True,
        type=Path,
        action="append",
        help="Exact reviewed JSON from the trusted consumer, outside the candidate change.",
    )
    args = parser.parse_args()
    if len(args.approval) != 1:
        parser.error("Supply exactly one --approval file.")
    try:
        print(normalized_commit(args.repo, args.base, args.candidate, args.approval[0]))
    except (ValueError, OSError, subprocess.CalledProcessError, RecursionError) as error:
        print(f"npm security patch verification failed: {error}", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    sys.exit(main())
