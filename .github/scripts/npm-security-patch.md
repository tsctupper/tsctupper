# Reviewed npm security lock updates

The inventory compares dependency pins as before unless its trusted consumer supplies an independently approved npm lock update. A version 1 approval covers one existing location in a root npm v3 lock, with identical dependency edges and metadata outside the reviewed `version`, `resolved` and `integrity` fields. The verifier checks exact Git blobs and requires the unchanged root manifest and the canonical public registry tarball URLs.

Use an independently controlled source for the approval. Bind it to the intended base and candidate trees and the reviewed policy distribution. Materialize its checked bytes in a temporary directory outside the candidate checkout. The approver establishes that the advisory applies, chooses its fixed version, verifies the upstream registry integrity and verifies the installed artifact in ordinary security and release checks. The helper verifies the declared lock transition offline.

The version 1 approval is a JSON object with exactly these fields.

| Field | Value |
| --- | --- |
| `version` | Integer `1` |
| `advisory` | Reviewed `GHSA-xxxx-xxxx-xxxx` identifier |
| `package` | Exact public npm package name |
| `location` | Exact npm lock `packages` key, such as `node_modules/example-package` |
| `before`, `after` | Objects containing exactly `version`, `resolved` and `integrity`. Use stable numeric npm versions increasing within the same major, canonical npm registry tarball URLs, and distinct canonical SHA-512 SRI values. |
| `before_lock_sha256`, `after_lock_sha256` | Lowercase SHA-256 digests of the exact Git lock blobs |

For an advisory that requires patching several installations of the **same package**, version 2 uses the same exact before/after lock SHA-256 digests, advisory and package at the top level, sets `version` to integer 2, and replaces the top-level `location`, `before`, and `after` with a `changes` array of 2–64 objects. Each object has exactly `location`, `before`, and `after` and independently satisfies all version 1 pin constraints. Every location must be unique. The verifier restores every reviewed pin to its original bytes semantically and rejects any other lock change. The actual comparison must measure each reviewed pin exactly once; other pins or graph changes are not granted an exception. The trusted consumer still binds the complete approval to the exact base and candidate trees and reviewed publisher, and the external reviewer must verify advisory applicability, integrity and release checks for every pin. Version 1 remains supported unchanged.

Version 3 bundles explicitly reviewed security pins for multiple advisory groups, including a situation where a vendor security patch raises the minimum versions of existing transitive dependencies. The top-level keys are `version` (integer 3), `changes` (2–64 unique locations), and the two exact lock SHA-256 digests. Each change has exactly `advisory`, `package`, `location`, `before`, `after`; optionally it may specify `dependency_ranges` with complete `before` and `after` maps. Dependency names cannot be added or removed. Every changed range must be a stable positive-major caret minimum that rises within the major; the reviewed child must satisfy both respective ranges. It must resolve to the same existing lock placement, and that child pin must be independently reviewed under the same advisory. All other lock metadata, root manifest, and locations remain immutable. The external reviewer must verify upstream manifests, that each pinned child satisfies the reviewed range, and compile/install/audit/test the actual candidate. No candidate-controlled approval, wildcard location, or new dependency is accepted. Version 1 and 2 remain compatible.

For a legacy consumer, materialize a synthetic Git comparison view and run the inherited comparator against it. The view uses the candidate tree with the approved base lock blob restored. Its Git objects remain unreferenced, and the checkout, index and refs stay intact. Then qualify the real candidate with the new comparator. The actual comparison reports the independently approved pin and applies all other inventory checks to the actual tree.

```bash
normalized_sha="$(python3 -I -S -B "$reviewed_policy/verify_npm_security_patch.py" \
  --repo . --base "$base_sha" --candidate "$candidate_sha" --approval "$trusted_approval")"
python3 -I -S -B "$inherited_policy/compare_dependencies.py" "$repo_id" "$base_sha" "$normalized_sha"
python3 -I -S -B "$reviewed_policy/compare_dependencies.py" "$repo_id" "$base_sha" "$candidate_sha" \
  --npm-security-approval "$trusted_approval"
```

Run ordinary checks and deliver artifacts from the real candidate SHA. Keep both comparisons in the release evidence.

## One-time Wedding Planner native test-toolchain transition

This is a separately reviewed, test-only migration from Docker-hosted acceptance to native PostgreSQL, Supabase Auth, PostgREST and headless Chromium. It does not grant a generic exception for new runtime or build dependencies. The existing exact-tree owner-controlled release envelope must bind the precise repository, base, candidate tree and independently reviewed publisher; it may include a distinct `toolchain` object only alongside an independently reviewed v3 security bundle:

```json
{"version": 1, "transition": "wedding-native-member-test-v1"}
```

This object alone is NOT an approval, and a candidate-authored or test-only object cannot supply the release owner's receipt. The application lock must first pass the v3 security normalizer. The pinned inherited Wedding scanner then compares the security-normalized candidate; the pinned canonical scanner compares the actual whole candidate with the reviewed npm security bundle. Both comparisons must independently identify exactly the fixed fixture-only additions and Docker removal in `verify_wedding_ci_toolchain.py`, with no other unreviewed pins, unknowns, coverage loss, or app/runtime change. The verifier checks both reports' exact revision identities and corresponding inventory totals. All application security, isolation and deployment checks remain required.

An independent reviewer must inspect native artifact URLs, digests, version and purpose, shared OS-library pins, the fixture-only npm lock, remote/local runner parity, process cleanup and test evidence. The exact publisher and candidate tree are recorded externally only after that review. Any source change, alternative tool or artifact pin outside the reviewed tree requires a new review; no wildcard, candidate-supplied receipt, or self-approval is accepted.
