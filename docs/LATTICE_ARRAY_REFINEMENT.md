# Literal array rows and integer lattice preservation

The mathematical row-update part of M06 now has two additional modules.
The rational reduction decisions remain a separate obligation.

`LllArrayLattice62` proves ten endpoints for the exact `Array (Array Int)`
operations in `LllRowReplay62.applyStep`. Its well-formedness predicate
requires the stated row count and a common column count. A valid reduction
has a previous row strictly before its target; a valid swap has an existing
previous row. These conditions supply every finite index.

The proofs identify the actual mapped subtraction and both array writes
with the typed row reduction/permutation in `IntegerLatticeRowOperations`.
They preserve dimensions before each subsequent step. Thus every finite
valid array replay preserves the entire integer lattice. The conclusion
does not depend on the particular integer reduction coefficients.

`ConcreteLll62Lattice` proves five endpoints for the published receipt:
the actual 22-by-22 host-shaped matrix is well formed, every recorded step
is valid, all dimensions remain correct, the full replay preserves its
lattice, and its certified witness row belongs to the original lattice.
It reuses the existing kernel-certified replay rather than recomputing
all 15,417 row operations in a new proof.

Both modules compile under `-M 2048`. Their exact axiom audits and source
freshness are included in the combined mathematics gate being completed
at this source checkpoint.

Remaining M06 work is precise: connect the source's rational normalization,
Gram–Schmidt coefficients, nearest-integer rule and Lovasz branch decisions
to the recorded operation sequence. The initial basis identity and the
fixed receipt/extractor are already certified. General lattice preservation
does not establish that arbitrary data exposes a chosen hidden vector;
any broader success claim still needs a justified short-vector/exposure
premise. See [the full mathematical queue](MATHEMATICAL_GAPS.md).
