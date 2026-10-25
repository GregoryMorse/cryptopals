# Complete finite Gram–Schmidt initialization

Current status (2026-10-24): **M06's stated mathematical scope is closed**.
The complete published execution and the finite-domain readout theorem
pass the [bounded certificate gate](LLL_BOUNDED_CERTIFICATE.md). The combined
audit passes 1,499 exact endpoints over 718 local modules at 2 GiB.
The detailed remaining-work lists below retain the earlier checkpoint's
ordering; those M06 mathematical steps are now discharged. Mixed parent
challenge and cryptographic sampling claims remain separate.

This formalizes the outer-construction part of M06 in
[the mathematical queue](MATHEMATICAL_GAPS.md), after its exact rational,
local-update and structural-rank proofs. It concerns rational vector
spaces and a finite initialization algorithm. Protocols, oracles and
cryptographic probability models are outside this workstream.

Five source/audit pairs add 61 theorem endpoints. Every body compiles on
Lean 4.35.0-rc3 with `-M 2048` and no diagnostics. The expanded combined
gate passes **1,499 exact endpoints**, Lake freshness across **718 local
dependency modules**, and all **725 pinned input hashes**. Only `propext`,
`Quot.sound` and `Classical.choice` occur. Focused source/audit targets and
its relevant dependency-family query use the 2 GiB cap; retained dependency caps are unchanged.
See the [completed receipt](benchmarks/mathematics-first-proofs.json).

| Module | Endpoints | Result |
|---|---:|---|
| `LllOrthogonalProjection62` | 9 | Projection against an ordered orthogonal prefix removes every old direction, preserves the rational span when appending a row, and cannot give a zero residual for a row outside that span. |
| `LllGramSchmidtConstruction62` | 12 | The actual finite append/fold construction preserves lengths and every prefix span, leaves all earlier rows unchanged, and gives orthogonal positive-norm output for arbitrary independent rectangular input. Ordinary linear independence supplies every prefix nonmembership condition. The computed row formula is proved at every index. |
| `LllGramSchmidtState62` | 23 | The interleaved inner loop returns exactly the projected row and its coefficient list. The source-shaped outer state has the right norm table, one coefficient row per input row and exactly `i` used coefficients in row `i`. Every used coefficient is the exact dot-product quotient against the final orthogonal rows. The returned rows and actual coefficient table reconstruct every original row. |
| `LllGramSchmidtGuard62` | 8 | The real zero-norm guard accepts every nonempty independent input, without a supplied successful-run premise. Arbitrary accepted executions refine the same state program and have orthogonal positive-norm rows. Empty input rejects. The complete valid-input contract includes shapes, norms, span and positivity. |
| `ConcreteLll62GramSchmidt` | 9 | The actual published host cells instantiate the general program. Structural input independence proves that initialization returns, with 22 orthogonal rows, coefficient-row lengths `0,…,21`, positive norms, correct used coefficients, exact reconstruction and unchanged rational span. No precomputed orthogonal data are supplied. |

## Program and invariant

`projectAndCoefficients` visits the previous orthogonal rows in source
order. It computes each coefficient against the original input row,
subtracts that projection from the evolving residual, and records the
coefficient. `push` appends the residual, its norm and its coefficient row;
`run` folds this step over the original rows. `checkedFold` performs the
source's zero-norm rejection, and `checkedRun` also rejects empty input.

The proof does not assume positive denominators/norms to make the outer
algorithm appear successful. Earlier manual-rational theorems supply the
arithmetic value/normalization correspondence. The new outer proof derives
positive squared norms from linear independence: prefix spans are equal,
the next independent input lies outside the previous span, its residual is
nonzero, and a nonzero rational vector has positive squared length.

Coefficient storage models exactly the strictly-below-diagonal cells that
the hosts use. C# allocates square rows whose unused default structs have
denominator zero; no theorem declares those unused cells normalized.
Length theorems ensure that each reconstruction sum pairs all `i` previous
orthogonal rows with all `i` coefficients, so list zipping loses no terms.
The preserved span here is a **rational** span. Integer lattice preservation
for the actual LLL row operations is a separate, already-proved result.

The concrete input wrapper keeps the input definition irreducible to the
elaborator. Its cell theorem still identifies every element with the real
host matrix. This prevents accidental numerical evaluation of the whole
Gram–Schmidt run during type checking; all conclusions follow from the
general program theorem and the proved input rank.

No Python/C# implementation changed in this checkpoint. The existing
[current runtime receipt](benchmarks/lll-mathematics-host-routes.json) still
matches its pinned sources and assembly: all four manual/reference routes
agree on 1,584 rational cases and 29 matrix traces, including every one of
the published matrix's 15,417 instructions. This executable evidence is
separate from the new universal and concrete Lean proofs.

## Remaining LLL mathematics

Initialization is proved and audited. The next 93 endpoints also prove
the global integer-basis/coefficient/norm invariant, complete size
reduction and adjacent swaps, finite replay, the exact source outer
iteration and its processed-prefix invariant. They preserve independence,
dimensions, positivity and the integer lattice. Reaching the end index
gives all reduction inequalities. See
[the global proof map](LLL_REDUCTION_INVARIANT.md).

The next 58 endpoints prove positive integer Gram-determinant potential,
total reduction and reduced output. Input dimensions/coefficient height
give polynomial swap and outer-iteration bounds. See
[the total-reduction proof map](LLL_TERMINATION.md). The next 74 endpoints
prove uniform norms and polynomial binary exponents for integer rows,
selected multipliers and raw coordinate arithmetic at every reached
descending frontier; see [the magnitude map](LLL_MAGNITUDE_BOUNDS.md).
Another 89 prove actual normalized rational representations and the
mathematical fresh source checker; see [the representation map](LLL_RATIONAL_REPRESENTATION.md).
The following 63-endpoint [polynomial-work checkpoint](LLL_POLYNOMIAL_WORK.md)
now closes M06.1c.3 for the default untraced algorithm in the stated
elementary model. Complete initialization, constructors/guards,
descending/outer loops, integer rows, administrative charges and
fresh checking compose into an explicit degree-eleven bit-work
polynomial.

The following [101-endpoint quality checkpoint](LLL_QUALITY.md) closes
M06.2: all-row and first-vector approximation, attained squared
successive minima over real radii, and product/Hermite bounds against
the original input Gram determinant. It also proves both signs under
a meaningful direction gap and audits the stronger all-vector gap
as impossible from dimension six. The following
[87-endpoint decision checkpoint](LLL_DECISION_TRACE.md) proves complete
checked traces, exact source/array replay and general receipt composition.
Its full published numerical certificate is now closed by the
[bounded construction](LLL_BOUNDED_CERTIFICATE.md). It also disproves
the meaningful first-vector direction gap for the fixed target; preserve
its certified row-one correspondence instead.

Original remaining work (now completed for the stated M06 mathematics):

1. **Published complete execution.** The fresh source checker is proved.
   Connect all reached rounding and
   Lovasz decisions to the existing row receipt. Its certified integer
   replay and returned witness are already available. Neither lattice
   membership nor general LLL reducedness proves that an arbitrary dataset
   exposes a specified hidden vector; that separate domain/exposure claim
   must remain explicit.

These are subgates of M06 and parent rows 25–26, not new challenge rows.
