# Bounded numerical LLL certificates

This continues [the complete decision-trace proof](LLL_DECISION_TRACE.md).
Two source/audit pairs add **20** mathematical endpoints. Their source
bodies compile with zero diagnostics on Lean 4.35.0-rc3 at `-M 2048`.
The expanded axiom/freshness audit is pending at this source checkpoint.
The full published numerical certificate remains open.

| Module | Endpoints | Result |
|---|---:|---|
| `LllDecisionTables62` | 11 | Canonical projection to meaningful coefficients and norms; exact size/swap/round projection; a total array decoder and checked round lifting. |
| `LllTableSegments62` | 9 | Finite segments, append composition, exact cache comparison, certificate soundness/completeness and lifting accepted complete segments to the original source checker. |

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

## Current numerical evidence

The first, middle and final 20-round pilots pass kernel checking under
2,048 MiB, with zero diagnostics and process times near eight seconds.
Those are bounded pilot proofs, not a complete 9,966-round receipt.
The full run still needs every block, an initial-source-table certificate,
the complete sparse-operation equality and the composed final theorem.

The previous monolithic attempt is stopped. Kernel evaluation is measured
before choosing the final block size. Generation/runtime agreement alone
does not close M06.3b.2 or the parent challenge.

The subsequent 100-round middle pilot also passes at 2 GiB. The production
proposal now has 100 independent source/audit pairs, each with a numerical
segment theorem and exact record/operation counts. Their full kernel build
is in progress; these generated theorem bodies are not a passing receipt.
The source proposal is reproducible with
`python scripts/generate_lll_bounded_certificates.py --write`.

The production checks now compose 20-round primitive certificates inside
each 100-round module. The first larger checks exceeded their resource
limit; the smaller checks preserve the identical schedule and endpoint
tables. Structural groups connect their sparse operations to explicit
integer lists before the final receipt comparison.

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
