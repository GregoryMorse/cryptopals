# Complete Set 3 mathematical entries and finite token counting

S3-R1 passes a fresh **176-name standard-axiom query**, including **63 new
declarations**. Unchanged P1/P3 padding, generator, actual-observation and
finite-search source checks are reused by exact hash. No exhaustive MT or
token-space experiment is run.

## Complete programs

The padding entry receives Boolean validity callbacks, IV and ciphertext.
The key/intermediate words occur only in correctness contracts. The adapter
proves penultimate-byte confirmation, every recovered byte, every block,
strict unpadding of the framed message and a full **4352 queries per block**
worst-case bound. The bound holds even for arbitrary Boolean responses;
successful readout additionally uses the displayed honest validity contract.

CTR recovery constructs ragged columns from only present bytes. Public cribs
contain row/column positions and known plaintext bytes; their masks are
derived from ciphertext. Out-of-range cribs and conflicting masks reject.
The program scans the finite byte alphabet, reconstructs every row and
preserves row counts/lengths. The common-width route computes the minimum,
truncates actual rows and returns every corresponding plaintext prefix.
The general ragged route also covers the retained tails under its explicit
crib-truth and uncovered-column score-separation admission. No expected
mask or plaintext collection is supplied to recovery.

The MT rows reuse exact 32-bit initialization/rolling recurrence, inverse
tempering, **624 actual generated observations**, prediction of arbitrary
future counts, complete timestamp and 65536-seed matching, and token scans.
They report all matches. Unique readout is conditional on uniqueness; no
unproved first-output or known-suffix collision law is asserted. In particular,
an ambiguous transcript is not silently turned into a guaranteed true first
candidate. Period/primitivity and physical entropy are not claimed here.

## Whole token-classification probability

The accepted token set is the exact image of the searched timestamps in
the finite space of length-L byte vectors. Its cardinality is at most
`min(window, now)+1`, while the uniform sample space has size `256^L`.
Lean proves that the actual detector accepts a sample exactly when that
sample lies in this set. Thus false-positive probability for a uniform
random negative token is bounded by `(window+1)/256^L`, without any MT
output-uniformity or independence hypothesis.

For `window <= 2000`, **18 bytes and 32 bytes** meet `2^-128`. The generic
union bounds for 16 and 17 bytes do not establish that target; this does
not assert that the actual distinct-token count attains its upper bound.
Keep the existing **16-byte legacy/reference configuration**. Use the
already configurable **32-byte route as the engineering profile**. Native
defaults are unchanged; selecting/checking that profile remains explicit
in the native release handoff.

The full negative event includes incorrect cipher inversion, omitted or
incorrect seed/token matches and false provenance acceptance. The proved
deterministic components vanish, leaving exactly the accepted-token set.
Authentic in-window tokens are never missed. The whole `2^-128` count
inequality also holds for arbitrary mixtures of those positive instances
and uniform negatives. Positive total mixture weight and the uniform
negative law are premises when interpreting the integer count as probability.
This is an exact finite-uniform result, not an empirical MT-bias estimate.

## Resources and boundaries

New padding/CTR sources pass with internal/Windows Job caps of 2048 MiB.
The finite-set library import reaches that Job cap; its retained failure
references a library file that exists. The unchanged import closure is
retained as the reason for a 3072 MiB Job envelope for the token/combined
modules. Their internal Lean limit stays 2048 MiB; the highest final peak
is 2284.914 MiB. Final logs, import/source hashes, snapshots, failed attempts
and exact memory records are pinned in
[the source receipt](benchmarks/challenge-set3-entry-math-proofs.json).

All source checks and the exact-name/standard-axiom query pass. This is
mathematical algorithm refinement, not native AST/compiler verification.
No native protocol source was changed, imported or executed; protected
delegated files are hash-checked only. Native/reference profile validation
remains a separate requirement. The whole 66-row and final R11 gates remain
open, and the published combined baseline stays 8691.
