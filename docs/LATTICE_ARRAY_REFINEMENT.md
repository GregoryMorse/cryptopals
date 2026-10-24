# Literal array rows and integer lattice preservation

The mathematical row-update part of M06 now has two additional modules.
The complete published branch-decision certificate remains a separate obligation.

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
freshness first passed in the 165-endpoint/234-local-module mathematics
gate and now pass in its expanded 1,029-endpoint/433-local-module gate,
with only standard foundational axioms. See the
[completed receipt](benchmarks/mathematics-first-proofs.json).

The next mathematical checkpoint adds source proofs for rational
normalization, exact rounding, finite dot/projection loops and all local
Gram–Schmidt size/swap formulas. See
[the 67-endpoint proof map and runtime receipt](LLL_RATIONAL_ARITHMETIC.md).
All 67 endpoints pass in the expanded 1,029-endpoint/433-module audit,
with focused source/audit targets and the combined query capped at 2 GiB.
Another 61 audited endpoints now prove the complete finite Gram–Schmidt
initialization, including its actual tables, positive residuals, all
zero-norm guards and the published instance. See
[the initialization proof map](LLL_GRAM_SCHMIDT.md). The next 93 audited
endpoints prove the full update/iteration invariant and processed-prefix
preservation; see [the global proof map](LLL_REDUCTION_INVARIANT.md).
Another 58 endpoints now prove integer potential, total reduction and
polynomial input-height swap/outer-iteration bounds; see
[the total-reduction proof map](LLL_TERMINATION.md). The next 74 endpoints
give uniform norms and all-frontier integer row/multiplier binary bounds;
see [the magnitude map](LLL_MAGNITUDE_BOUNDS.md). Another 89 prove
normalized rational representation and fresh checker correspondence;
see [the representation map](LLL_RATIONAL_REPRESENTATION.md). Complete
manual arithmetic and bit work are proved in the stated elementary model;
see [the polynomial-work map](LLL_POLYNOMIAL_WORK.md).
The following [101-endpoint quality checkpoint](LLL_QUALITY.md) closes
M06.2: all-row and first-vector approximation, attained squared
successive minima over real radii, and product/Hermite bounds against
the original input Gram determinant. It also proves both signs under
a meaningful direction gap and audits the stronger all-vector gap
as impossible from dimension six. Another 87 endpoints prove complete
checked decisions, generated accepting traces and exact sparse/array
replay. The general final receipt composition is proved; its full
published numerical certificate remains open. The fixed target's
meaningful first-vector direction gap is disproved by a shorter vector
in its original lattice. See [the decision scope](LLL_DECISION_TRACE.md).

Complete recorded branch decisions and justified actual exposure remain open.
The initial basis identity and the
fixed receipt/extractor are already certified. General lattice preservation
does not establish that arbitrary data exposes a chosen hidden vector;
any broader success claim still needs a justified short-vector/exposure
premise. See [the full mathematical queue](MATHEMATICAL_GAPS.md).

## Next mathematical subgates

1. **Rational representation and nearest integer: audited and closed.**
   Both hosts have complete manual and efficient reference routes. New
   Lean proofs establish sign/cancellation, canonical uniqueness,
   arithmetic correspondence, signed division semantics and exact
   nearest-integer rounding with ties away from zero. The published
   matrix's 15,417 instructions match in all four executable routes.
2. **Gram–Schmidt initialization closed; local update algebra proved.**
   The dot accumulator, finite projections, residual/orthogonality,
   size-reduction and all adjacent-swap norm/coefficient formulas have
   proofs. The general source basis and published instance have structural
   full-rank proofs. The complete finite initialization now has exact
   coefficient/norm tables, reconstruction, positive residuals and a
   proved guard-completion theorem. The global invariant is now proved
   through every admissible size reduction/swap and the complete descending
   loop. C# leaves unused
   `Rational[][]` cells at the default denominator-zero struct value: the
   invariant must cover every cell actually read below the diagonal, rather
   than falsely assert that all allocated cells are normalized rationals.
3. **Total reduction, mathematical bit work and quality proved; fixed execution open.**
   The exact `delta = 99/100` iteration, descending rounding loop, source
   index bounds and `max(index-1,1)` transition preserve the processed
   prefix. Reaching the end index supplies all reduction inequalities.
   Integer potential, total-loop termination and polynomial outer-work
   bounds and all-frontier integer row/multiplier binary bounds are now
   proved. Normalized rational representations and the fresh source checker
   are also proved. Another 91 endpoints establish scalar raw heights,
   normalization, Euclidean/scalar bit-model work and normalized
   initialization dot prefixes; see [the scalar map](LLL_SCALAR_ARITHMETIC.md).
   Another 80 prove raw dot operands, actual initialization projection-loop
   work and reached size/swap/Lovasz expression/call-graph bounds; see
   [the expression map](LLL_EXPRESSION_WORK.md). Another 63 compose all
   phases into an explicit degree-eleven bit-work bound for the default
   untraced algorithm in the stated elementary model, including constructors,
   guards, integer rows and administrative allowances; see
   [the polynomial-work map](LLL_POLYNOMIAL_WORK.md). Another 101 endpoints
   prove quantitative basis quality, actual squared successive minima and
   input-determinant bounds; see [the quality map](LLL_QUALITY.md). Connect
   the fixed execution to its 15,417-operation receipt. The general assertion that
   LLL exposes a specified hidden vector still needs a separate justified
   premise; it does not follow from lattice preservation or reducedness.
