# Historical evidence replay after the C1 checkpoint

The original scan/seek receipt pins 19 development files. C1 added 70 further
files to the same append-only development folder. The original scan/seek
checkpoint command regenerates its entire metadata object from that current
folder and therefore fails its final equality check: the only differing
field is `developmentEvidenceSha256`. None of its 19 original archived files,
proof sources, compiler records or axiom reports changed.

Use the pinned-evidence checker for historical replay:

```text
python -X utf8 scripts/check_pinned_math_evidence.py docs/benchmarks/padding-search-primitives-math-proofs.json docs/benchmarks/padding-controller47-entry-math-proofs.json
```

This verifies every file actually pinned by each receipt, its complete source
and dependency hashes, successful source/memory records and exact literal-name
standard-axiom logs. It permits unrelated later archive entries, which belong
to their later checkpoint. It changes no receipt, proof, log or historical
helper and does not claim the old regeneration command passes. It is an
evidence check, not a fresh kernel build.

Both receipts pass: 17 historical names and 57 current C1 audit names. C1
freshly compiled its two new sources and fresh audit; the unchanged scan/seek
source checks remain pinned accepted evidence. The full release still
requires the separate fresh combined source build.

Subsequent C2 checks must use separate work and development directories so
the C1 archive remains frozen. The final preflight must distinguish immutable
pinned evidence from the contents of a growing directory; it must never
remove failed proof evidence just to make an old metadata comparison pass.
