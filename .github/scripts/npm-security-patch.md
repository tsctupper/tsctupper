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

For a legacy consumer, materialize a synthetic Git comparison view and run the inherited comparator against it. The view uses the candidate tree with the approved base lock blob restored. Its Git objects remain unreferenced, and the checkout, index and refs stay intact. Then qualify the real candidate with the new comparator. The actual comparison reports the independently approved pin and applies all other inventory checks to the actual tree.

```bash
normalized_sha="$(python3 -I -S -B "$reviewed_policy/verify_npm_security_patch.py" \
  --repo . --base "$base_sha" --candidate "$candidate_sha" --approval "$trusted_approval")"
python3 -I -S -B "$inherited_policy/compare_dependencies.py" "$repo_id" "$base_sha" "$normalized_sha"
python3 -I -S -B "$reviewed_policy/compare_dependencies.py" "$repo_id" "$base_sha" "$candidate_sha" \
  --npm-security-approval "$trusted_approval"
```

Run ordinary checks and deliver artifacts from the real candidate SHA. Keep both comparisons in the release evidence.
