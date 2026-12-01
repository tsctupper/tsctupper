# Reviewed npm security lock updates

The inventory compares dependency pins as before unless its trusted consumer supplies an independently approved npm lock update. One approval covers one existing location in a root npm v3 lock, with identical dependency edges and metadata outside the reviewed `version`, `resolved` and `integrity` fields. The verifier checks exact Git blobs and requires the unchanged root manifest and the canonical public registry tarball URLs.

Use an independently controlled source for the approval. Bind it to the intended base and candidate trees and the reviewed policy distribution. Materialize its checked bytes in a temporary directory outside the candidate checkout. The approver establishes that the advisory applies, chooses its fixed version, verifies the upstream registry integrity and verifies the installed artifact in ordinary security and release checks. The helper verifies the declared lock transition offline.

The approval is a JSON object with exactly these fields.

| Field | Value |
| --- | --- |
| `version` | Integer `1` |
| `advisory` | Reviewed `GHSA-xxxx-xxxx-xxxx` identifier |
| `package` | Exact public npm package name |
| `location` | Exact npm lock `packages` key, such as `node_modules/example-package` |
| `before`, `after` | Objects containing exactly `version`, `resolved` and `integrity`. Use stable numeric npm versions increasing within the same major, canonical npm registry tarball URLs, and distinct canonical SHA-512 SRI values. |
| `before_lock_sha256`, `after_lock_sha256` | Lowercase SHA-256 digests of the exact Git lock blobs |

For a legacy consumer, materialize a synthetic Git comparison view and run the inherited comparator against it. The view uses the candidate tree with the approved base lock blob restored. Its Git objects remain unreferenced, and the checkout, index and refs stay intact. Then qualify the real candidate with the new comparator. The actual comparison reports the independently approved pin and applies all other inventory checks to the actual tree.

```bash
normalized_sha="$(python3 -I -S -B "$reviewed_policy/verify_npm_security_patch.py" \
  --repo . --base "$base_sha" --candidate "$candidate_sha" --approval "$trusted_approval")"
python3 -I -S -B "$inherited_policy/compare_dependencies.py" "$repo_id" "$base_sha" "$normalized_sha"
python3 -I -S -B "$reviewed_policy/compare_dependencies.py" "$repo_id" "$base_sha" "$candidate_sha" \
  --npm-security-approval "$trusted_approval"
```

Run ordinary checks and deliver artifacts from the real candidate SHA. Keep both comparisons in the release evidence.
