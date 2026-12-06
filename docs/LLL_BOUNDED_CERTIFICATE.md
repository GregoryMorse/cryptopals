# Bounded numerical LLL certificates

This continues [the complete decision-trace proof](LLL_DECISION_TRACE.md).
The complete published numerical certificate now compiles with zero
diagnostics on Lean 4.35.0-rc3 at `-M 2048`. It checks **9,966 rounds**,
**106,380 decisions** and the exact **15,417-operation** receipt. The
actual total source reducer returns the certified integer matrix, takes
exactly 9,966 iterations, and has the specified target in **row 1**.
The expanded gate passes **5,896 exact endpoints**, Lake freshness across
**2281 local modules**, and all **2288 pinned input hashes**. Only
`propext`, `Quot.sound` and `Classical.choice` occur. Every new source/
audit target and its relevant dependency-family query use `-M 2048`; retained dependency
caps are unchanged. See [the exact receipt](benchmarks/mathematics-first-proofs.json).

| Module | Endpoints | Result |
|---|---:|---|
| `LllDecisionTables62` | 11 | Canonical projection to meaningful coefficients and norms; exact size/swap/round projection; a total array decoder and checked round lifting. |
| `LllTableSegments62` | 9 | Finite segments, append composition, exact cache comparison, certificate soundness/completeness and lifting accepted complete segments to the original source checker. |
| Source initialization | 10 | Closed-form decomposition, actual initializer identification and checked equality with the first numerical table. |
| `LllTableComposition62` | 2 | Sparse append and exact source iteration count. |
| Numerical blocks | 300 | All 100 blocks, record counts and operation counts, composing 20-round primitive checks. |
| Structural groups | 40 | Ten composed groups with exact sparse emission. |
| Receipt correspondence | 11 | Ten bounded comparisons with the existing operation stages and a general split/reassembly identity. |
| `ConcreteLll62NumericalCertificate` | 10 | Full certificate, counts, original source acceptance, receipt guard, actual output and row-one target. |
| Wider-domain arithmetic | 14 | Nine prefix/saturation/separation endpoints and five planar sign/readout endpoints, with explicit hypotheses. |
| `LllCompleteReadout62` | 4 | The actual total reducer's oriented modular readout under a proved finite geometric certificate, including both signs and canonical representatives. |

## Meaningful tables and undefined cells

Only the strictly lower coefficient triangle and squared norms determine
rounding and Lovasz. The original source intentionally leaves unused cells
outside the stored coefficient-row prefix undefined. The projection masks
those cells to zero; it never evaluates their out-of-range source lookups.
This does not assert that allocated unused host cells contain valid values.

The existing unit-triangular reduction and swap identities prove that this
projection commutes with every admissible source update. No basis rows or
orthogonal witnesses are evaluated by the numerical table checker. The
round projection handles actual half ties, zero skips and forward moves.

Array decoding uses explicit defaults, making the certificate's data a
total table. Source correspondence still requires equality of its initial
projected table, every segment endpoint and the final loop index. A short
or incorrect numerical array does not acquire correctness from its shape.

## Independent segment checks

`follow` executes a finite list of rounds from a cache and cursor. A segment
certificate checks its actual result against a supplied endpoint table
and cursor. Soundness gives exact equality; completeness and the append
theorem compose independently checked segments. Full accepted segments
with an ended cursor lift to acceptance by the original complete source
checker, which already identifies the unique total reducer and exact row
receipt. Supplied snapshots are numerical proposals, not hypotheses.

The checker skips zero arithmetic updates. Within a block it retains the
functional tables; explicit numeric snapshots reset the computation at
block boundaries. Although array materialization is proved to preserve
table values, rebuilding the whole table each round made the kernel
expand large nested arrays, so the numerical checker does not use it.

Normalized rational literals carry kernel-checked denominator and
coprimality proofs. Numerical checks use `decide +kernel`; no native
decision axiom or trusted external evaluator supplies their proofs.

## Complete numerical evidence

Every production block passes kernel checking under 2,048 MiB. Their
aggregate Lake freshness check passes. The initial-source-table equality,
all ten structural groups, every bounded operation-stage comparison and
the complete final theorem also compile with zero diagnostics under the
same limit. The 100-leaf build took 2,043.411 seconds with two compilers;
the final composed source proof took 10.118 seconds. These are measured
build times, not complexity bounds.

The checked source is reproducible with
`python scripts/generate_lll_bounded_certificates.py --write`.
Generate the structural groups, receipt bridges and final composition with
`python scripts/generate_lll_trace_composition.py`. Generators propose data;
Lean checking supplies the proofs.

The production checks now compose 20-round primitive certificates inside
each 100-round module. The first larger checks exceeded their resource
limit; the smaller checks preserve the identical schedule and endpoint
tables. Structural groups connect their sparse operations to explicit
integer lists. Ten bounded comparisons identify those lists with fragments
of the existing 100-operation receipt stages. A general take/drop identity
reassembles the fragments structurally. No final 15,417-item decision
calculation or definitional comparison is needed.

Earlier monolithic round checking failed at 2 GiB. A later whole-receipt
comparison also exceeded both 2 and 3 GiB. Those probes are stopped and
superseded by the bounded construction; the final proof uses 2 GiB.
Numerical M06.3b.2 is closed. M06.3c's finite geometric domain is proved
below; fresh-data sampling laws and mixed parent obligations remain separate.

## Source initialization and wider-domain mathematics

`LllScaledBasisTables62` proves the closed-form diagonal decomposition for
the scaled diagonal/two-row layout in every dimension, with nonzero
modulus and scale. Decomposition uniqueness identifies the actual source
initializer's coefficient and norm tables. `ConcreteLll62InitialTables`
instantiates this theorem; `ConcreteLll62InitialCertificate` kernel-checks
its equality with the first proposed numerical table. These ten endpoints
compile with zero diagnostics at 2 GiB, without evaluating or assuming a
successful complete numerical Gram--Schmidt initialization.

`LllPrefixExposure62` adds nine general endpoints for a finite orthogonal
separation certificate around a whole short prefix. If there are `k`
independent lattice vectors of squared length at most `R`, and every
reference orthogonal norm from index `k` exceeds `alpha^(m-1) * R`, the
actual reducer's first `k` rows belong to that reference prefix's integer
sublattice. The hypotheses are explicit. This conclusion is membership,
not an exact target, sign or extraction-success claim. It identifies the
actual integer sublattice and proves saturation within the full lattice:
membership of a nonzero integer multiple implies membership of the vector.
An additional version constructs the admissible radius from the finite
reference prefix itself. In particular, this
does not assert that the fixed rank-22 instance satisfies the certificate.
It handles nuisance directions without replacing the false first-vector
premise by another unproved assumption.

`LllPlanarReadout62` proves five integer-arithmetic endpoints for coordinates
`(a*q - b*d, b*q)`. For `q > 0`, a final-coordinate absolute value of `q`
forces `b = 1` or `b = -1`; orienting the other coordinate by that sign and
reducing modulo `q` returns `d % q`, independently of the integer `a`.
For canonical `0 <= d < q`, it returns `d` exactly. This proves the sign
and axis-shift implication, not that an arbitrary reduced basis must
contain a row satisfying the guard. All five source bodies compile with
zero diagnostics at 2 GiB.

`LllCompleteReadout62` composes the geometric and arithmetic results for
the **actual total reducer**. Its finite-reference theorem assumes an
independent input basis, a valid reference basis for the same integer
lattice, explicit orthogonal separation, and target coordinates
`(a*q - d, q)` with `q > 0`. It derives the first returned row up to sign
and proves that oriented modular readout returns `d % q`, or `d` for a
canonical representative. No successful output, supplied trace or
readout-success hypothesis is assumed. All four source bodies compile
with zero diagnostics at 2 GiB.

This is a precise sufficient domain for the wider theorem. The published
target does not meet the first-vector direction condition and is instead
covered by its unconditional, exact **row-one** certificate above. Neither
result asserts success for arbitrary data outside its stated domain or
establishes a probability law for fresh cryptographic samples.

## Conditional 128-dataset retry route (2026-12-06)

`FiniteRetryMany62` implements a first-success selector over 128 independent
finite datasets. Lean proves that a returned value is sound, every tape
with one good dataset succeeds, and the set of failing tapes is contained
in the product of the one-dataset bad set. It counts that product exactly.
If at most half of the source datasets omit the signed target row, the
wrong-or-missing probability is at most `2^-128` under the uniform
independent product law. `BiasedLllManyFailure62` instantiates this theorem
with the actual initialized LLL reducer and all-row scanner. The five-name
exact axiom audit passes Lean 4.35.0-rc3 at `-M 2048` with standard axioms.

This changes the required one-dataset exposure premise from the earlier
two-run bound of at most `1/q` bad samples to at most one half, at the
cost of up to 128 complete reductions. **Neither the half-bad count nor
the actual fresh-sample source law is proved.** The current Python/C#
routes have not adopted this 128-dataset selector. It is an extension beyond
the current deterministic Python/C# source. For that fixed source,
`ConcreteLll62NumericalCertificate` separately proves the total reducer's
9,966 iterations, 15,417 emitted operations and row-one witness.
`ConcreteChallenge62WholeMath.fixed_result` proves the integer equations and
public-checked extraction; `fixed_bad_empty` and `fixed_failure_zero` prove
zero mathematical failure. Its three-name exact axiom audit passes Lean
4.35.0-rc3 at `-M 2048` with standard axioms only. The source-reducer and
extraction import graphs are audited separately because a redundant combined
import exceeded 4 GiB. Fresh-data exposure remains open, but is not a premise
of the fixed-source result.
