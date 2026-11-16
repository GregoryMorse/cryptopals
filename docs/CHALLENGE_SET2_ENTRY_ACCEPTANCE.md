# Observed-only Set 2 entry composition

S2-R1 is accepted in **105 exact source/name/standard-axiom checks**, with
**19 new proof declarations**. Ten declarations cover observed discovery
and recovery; nine cover the eight complete bad events and the strict
padding equivalence. The earlier Set 1 component remains separately
accepted. Their deduplicated receipt union has 310 names and 37 sources;
this is not a fresh combined publication.

## Discovery and complete readout

The length-growth program receives only a ciphertext-length callback.
It scans at most 256 public candidate lengths. For every suffix, including
an empty one, it derives the first increase, the 16-byte block size and
the exact suffix length, then supplies the derived count to the complete
256-byte-dictionary recovery loop. The true suffix length is absent from
the executable discovery/recovery interface.

The prefix program receives chosen-marker block observations and observed
ciphertext block counts. It scans the finite ciphertext range to find the
first difference, checks bounds before reading its fourth block, and scans
all sixteen padding trials. It derives the exact prefix length, padding
and skipped-block count. No secret length, first-difference index, successful
scan or preselected padding is supplied. Existing geometry proves both
first-difference minimality and fourth-block availability, even with an
empty suffix. The suffix-byte family may depend on the padding trial,
covering the changing PKCS#7 tail rather than assuming one fixed tail.

The complete prefix composition uses the derived metadata to drop prefix
blocks from dictionary responses and subtract the observed prefix length
from length measurements. It then discovers the suffix length and returns
the complete secret. Prefix blocks, key and secret occur only in oracle
model/correctness parameters. The normalized block count is explicitly
related to the derived metadata; no successful recovery is an admission.

## Whole events and evidence

`Set2ChallengeLedger` gives explicit empty whole-bad-event results for
9-16: padding return/alignment, CBC inversion, both mode-classification
branches, observed-length suffix recovery, the complete profile layout,
observed-prefix recovery, strict padding acceptance in both directions,
and arbitrary desired-block CBC delta algebra. The two-run mode proof
works for every key and admitted prefix without a random-collision premise.
Strict validation covers every well-formed suffix, not just generated
padding or a few examples.

Every current Set 2 source is freshly checked, with the earlier byte/AES
sources reused by exact hash. All new source and query runs have both a
2,048 MiB internal limit and a measured 2,048 MiB Windows Job limit.
The largest observed peak is 1,877.531 MiB for the existing CBC vector
source. Failures, snapshots, import/source hashes, final logs and peaks are
retained in [the source receipt](benchmarks/challenge-set2-entry-math-proofs.json).

This is mathematical algorithm refinement, not native AST/compiler or
runtime verification. No Python/C# protocol source was changed or executed.
Manual/reference source bindings and the separate native release boundary
belong to the ordered disposition ledger. Protected drafts remain intact.
R10.4e.2 and the full 66-challenge goal remain open. The published combined
baseline stays 8691 until the fresh R11 source/name/axiom build passes.
