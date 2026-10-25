# Total LLL reduction and quantitative work

Current status (2026-10-24): **M06's stated mathematical scope is closed**.
The complete published execution and the finite-domain readout theorem
pass the [bounded certificate gate](LLL_BOUNDED_CERTIFICATE.md). The combined
audit passes 1,499 exact endpoints over 718 local modules at 2 GiB.
The detailed remaining-work lists below retain the earlier checkpoint's
ordering; those M06 mathematical steps are now discharged. Mixed parent
challenge and cryptographic sampling claims remain separate.

This continues [the global LLL invariant](LLL_REDUCTION_INVARIANT.md).
Seven source/audit pairs add 58 endpoints. All seven mathematical bodies
compile with Lean 4.35.0-rc3, `-M 2048` and no diagnostics. The expanded
combined gate passes **1,499 exact endpoints**, Lake freshness across
**718 local dependency modules**, and all **725 pinned input hashes**.
Only `propext`, `Quot.sound` and `Classical.choice` occur. Focused targets
and its relevant dependency-family query use the 2 GiB cap; retained dependency settings
are unchanged. See the [completed receipt](benchmarks/mathematics-first-proofs.json).

| Module | Endpoints | Mathematical result |
|---|---:|---|
| `LllGramDeterminant62` | 10 | Every integer basis prefix factors through the actual unit-triangular rational transformation. Its Gram determinant is exactly the product of orthogonal squared norms and is a positive integer. The empty determinant is one. |
| `LllIntegerPotential62` | 11 | The product of all prefix determinants is a positive integer. Descending size reduction preserves it. A source adjacent swap multiplies it by exactly `combinedNorm / oldLeftNorm`; a failed Lovasz test strictly decreases its natural value. |
| `LllTermination62` | 9 | `potential * (m+1) + (m-index)` strictly decreases on every source outer iteration. A total recursive reducer has a finite execution of those iterations and returns a valid reduced state with the same integer lattice. |
| `LllCompleteReduction62` | 6 | The proved actual initialization composes with the complete loop on arbitrary independent integer input. The empty basis is included as a zero-step case. The output preserves linear independence and the lattice, and satisfies every size and Lovasz inequality. |
| `LllWorkBound62` | 8 | A trace with `s` swaps multiplies the potential by at most `(99/100)^s`; its outer-iteration count is at most `m-index+2s`. Every 100 swaps halve the bound. Initial potential below `2^B` gives fewer than `100B` swaps and at most `m-index+200B` outer iterations. |
| `LllInputHeight62` | 7 | From dimensions and input coefficient height alone, bound every Gram entry and prefix determinant, then the global integer potential. This supplies an explicit polynomial `B` for the work theorem. |
| `ConcreteLll62Termination` | 7 | The published 22-dimensional input instantiates total source execution, valid reduced output, independence, lattice preservation and a conservative finite iteration bound. No final matrix or successful branch trace is supplied. |

## Exact potential and termination

For the first `k` integer rows, let `G_k` be their Gram matrix, formed with
integer dot products. The invariant's orthogonal rows give

```
G_k = U_k D_k U_k^T,
det(U_k) = 1,
det(G_k) = product_{i<k} norms[i] > 0.
```

The proof uses algebra over the rationals and the integer-cast determinant
identity. It does not supply real-valued determinant estimates or computed
Gram determinants as hypotheses. The potential is

```
P = product_{k=1..m} det(G_k), a positive integer.
```

All prefix products survive size reduction. An adjacent swap changes only
the prefix ending at its left row; the complete prefix containing both
rows has the unchanged two-norm product. Consequently the global ratio
is exactly `combinedNorm / oldLeftNorm`. On the failed `delta=99/100`
branch that ratio is strictly below `99/100`.

The natural measure `P*(m+1)+(m-index)` decreases on both branches. A
forward move keeps `P` and lowers the second term. A swap lowers integer
`P` by at least one, which absorbs any retreat of the bounded source index.
This justifies a total `finish` function for the actual outer iteration,
including its full descending rounding loop and boundary retreat.

`Execution` records exactly those source iterations and a terminal index.
`finish_execution` proves the total function produces such a finite
execution. Preservation and processed-prefix theorems then establish the
output postconditions. There is no externally supplied termination
predicate, successful-result callback or preselected instruction list.

## Quantitative work from input size

If the absolute value of each entry of an `m` by `n` basis is at most
`2^h`, the proved sufficient potential bit budget is

```
B = m*m*(m+n+2*h) + 1.
```

The bound deliberately uses the elementary determinant expansion estimate
`k! * maxEntry^k` rather than requiring a sharp Hadamard estimate. It is
loose but polynomial in dimensions and input coefficient height.
The source reducer performs at most

```
m - 1 + 200*B
```

outer iterations. The theorem also constructs a swap count below `100*B`.
The published input has every entry at most `2^133`, checked in the kernel.
Thus `B=150041` and the proved conservative outer-iteration ceiling is
`30,008,221`. This is an upper bound, not the measured instruction count;
an outer iteration can perform several row reductions.

The generic proof is instantiated without evaluating a 22-dimensional
determinant or the entire numerical reduction in Lean. The existing four
Python/C# routes' exact 15,417-instruction comparison remains separate
runtime evidence for the supplied matrix receipt.

## Remaining M06 obligations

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

1. **Published branch correspondence.** The used decomposition is now
   proved unique, and the guarded fresh source checker accepts the total
   reducer's output on independent nonempty input. Certify the reached
   rounding and Lovasz choices against the existing row receipt, including
   skipped zero reductions and forward moves. Fresh-checker acceptance
   does not identify the exact output with that supplied receipt.

The official matrix's fixed replay, extraction and witness certificates
already exist. A general assertion that a specified hidden vector is
returned still requires a justified exposure/success domain; neither
total reduction nor lattice membership supplies that assertion. M06 and
the mixed parent rows stay open for these remaining requirements.

### Ordered mathematical proof blocks

These are subdivisions of the existing M06 obligations, not new challenge
requirements or a claim that one lemma closes the entire paper.

| Order | Concrete endpoint |
|---|---|
| M06.1a — closed | Initialization does not increase the corresponding input squared norm. All reached outer states and descending frontiers have uniform upper and reciprocal lower orthogonal-norm bounds, derived from positive integer prefix Gram determinants. See [the 74-endpoint magnitude checkpoint](LLL_MAGNITUDE_BOUNDS.md). |
| M06.1b — closed | Every reached outer state and internal descending frontier has input-height polynomial binary exponents for integer row coordinates, selected nearest multiples and raw integer coordinate-update arithmetic, including signs and both source branches. |
| M06.1c.1–2 — closed | Integer Gram-adjugate projections and actual normalized numerator/denominator bounds are proved, including all reached frontiers and initialization prefixes. See [the representation map](LLL_RATIONAL_REPRESENTATION.md). |
| M06.1c.3 — closed in the stated model | Complete constructor/scalar/integer/loop and administrative charges, including fresh checking, give an explicit degree-eleven whole-program bound. See [the precise scope](LLL_POLYNOMIAL_WORK.md). |
| M06.2 — closed | All-row and first-vector approximation against actual attained squared successive minima, including real radii, and product/Hermite bounds against the input Gram determinant. Relative primitivity gives both signs under an explicit meaningful direction gap; actual-data exposure remains separate. See [the quality scope](LLL_QUALITY.md). |
| M06.3a — closed | Used Gram–Schmidt decomposition uniqueness, fresh table agreement, successful independent-input guard and exact finite size/Lovasz scans prove the fresh source checker accepts the total output. |
| M06.3b | Certify the exact source rounding/Lovasz sequence for the published receipt, including zero skips and forward index moves, and compose with its existing replay/extractor. |
