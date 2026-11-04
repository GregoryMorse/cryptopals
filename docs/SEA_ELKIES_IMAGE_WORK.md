# Complete one-image Frobenius preparation

Source checkpoint: **2026-11-04**. Subgate **A6d.2e.3d.2a is source-closed**
in **67 endpoints across nine modules**: 27 preceding core endpoints and
40 new seed/constructor/runtime endpoints. Every source passes with zero
diagnostics, and the complete exact-name axiom inspection passes at
**2048 MiB**, using **Lean 4.35.0-rc3** and standard axioms only. All 27
preceding names and axiom sets are preserved. The [complete source receipt](benchmarks/sea-elkies-preparation-source-checkpoint.json)
pins the sources, permanent audits, compiler results, every name/axiom set
and the verified aggregate-query hash. Combined registration is pending.

The registered combined audit remains **8,691 endpoints**. The checked
wrapper and complete Elkies/SEA costs remain open. The [complete homogeneous-kernel program](SEA_ELKIES_HOMOGENEOUS_WORK.md)
is now separately source-closed in 40 audited endpoints at 2 GiB. Next is
**3d.4**, the checked eigenvalue wrapper, in the [ordered mathematics queue](PURE_MATH_NEXT.md).
The [eager recursive split package](SEA_ELKIES_EAGER_RETRY_WORK.md) is now
source-closed in 76 endpoints at 2 GiB.
The [complete half scan](SEA_ELKIES_HALF_SCAN_WORK.md) and whole fresh-entry
cost composition are now separately source-closed in 49 endpoints.
The [complete signed row](SEA_ELKIES_SIGNED_ROW_WORK.md) is now separately
source-closed in 40 endpoints at 2 GiB.

## Actual source schedules

| Route | Component initialization | Seed and one image |
| --- | --- | --- |
| Python | Normalize the raw modulus with its computed manual leading inverse; create the fresh reciprocal cache; eagerly reduce X, the cubic and a; create the empty certified-unit cache; then reduce and square-check an optional root. | Read stored X/Y for the seed. Compute one ordinary polynomial power of stored X to p, one power of the stored cubic to (p−1)/2, then project the latter times the ordinate. |
| C# | Normalize the raw modulus with its computed manual leading inverse; create fresh reciprocal and empty unit caches; retain the raw optional root and an empty lazy-cubic slot. | Read X/Y for the seed, then read both properties again for the two full quotient-pair powers to p. Each optional-root getter executes its reduction. |

The older classical helper's four-power, two-image schedule is not used.
The existing manual binary-power, reciprocal reduction, five-product pair
arithmetic, projection and extended-Euclid theorems supply the executed
primitive programs and their prices. Every binary power retains its unused
final square. Leading inverse and raw modulus normalization are paid even
for a monic input. No callback budget or successful transcript is assumed.

Python's optional-root square/equality check is an actual rejection branch.
The proof retains the work and cache state reached before that exception;
the seed and image are skipped. C# has no corresponding constructor guard,
and none is added to its model. Its selected-root geometric meaning is an
explicit condition supplied by the later split proof. The original unsplit
entry has no selected-root condition to assume.

## Original-input bounds and generated state

For original modulus `low++[lead]`, optional raw root `r`, and signed curve
parameters a,b, the envelopes are:

- `d = low.length`;
- `W = max(4, d+1, r.length)`, with an absent root assigned length zero;
- `H = 1 + max(bitlen(p), bitlen(|a|), bitlen(|b|), maximum modulus-cell bitlen, maximum root-cell bitlen)`.

The maximum over an empty cell array is zero. H and W are functions of
the original component arguments. The proof derives `p < 2^H`, every
raw coefficient/root/cubic bound and the exact normalized degree d.
It then derives every eager prepared buffer and cache bound from the
executed constructor. The final theorem gives
`work + potential(final) ≤ budget(original arguments)` for both constructor
outcomes. Its budget composes the full manual modulus constructor,
eager/lazy initialization, seed and one-image programs.

The Python powers and projection preserve lazy-cubic potential. The C#
proof telescopes the shared cache state through both powers and getters.
A positive full-pair power loads the cubic even when an ordinate component
is zero, so that load is charged. Fresh initialization supplies the actual
initial potential; a favorable prefilled cache is not a premise.

Every returned seed/image coordinate is proved canonical and bounded.
The generated point-program context is derived from the original modulus
and parameters. The arithmetic runtime satisfies its full invariant, and
the certified-unit cache is proved empty and valid. Preparation performs
no unit queries; later scan queries must account for each reached insertion.

## Meaning and domain

For source use, the modulus is nonconstant with nonzero leading coefficient
over the prime field. The source wrapper supplies the actual field domain
`p > 3`. Earlier guards establish the legal component domain; their full
parent-wrapper composition remains in **3d.4**. This gate covers both
outcomes of the constructor within that domain, including a bad optional
Python root. Costs need no accepted-root hypothesis.

Over **every field extension**, at **every root of the original raw
modulus**, the returned seed evaluates to `(x,y,1)` and the single image
evaluates to `(x^p,y^p,1)` for the original curve equation
`y² = x³ + ax + b`. Manual modulus normalization preserves those roots.
Python's stored X/cubic/root meaning is derived; it is not a prepared-value
oracle. Optional selected roots have their polynomial equation and
ordinate value as explicit mathematical conditions. For the actual
unsplit call, acceptance and coordinate meaning require no selected-root
conditions. The generic exponent core lemmas retain their stated
natural/odd-exponent domains, and both ordinate signs are covered.

The later recursive-split package must still derive each child's domain
and input sizes from its parent and sum every child plus abandoned work.
This local component budget does not close that global tree bound.

| Module | Checked endpoints |
| --- | ---: |
| `SEAElkiesOrdinateRead` | 11 |
| `SEAElkiesPythonImageWork` | 7 |
| `SEAElkiesCSharpImageWork` | 5 |
| `SEAElkiesImageMeaning` | 4 |
| `SEAElkiesSeedImageWork` | 11 |
| `SEAElkiesPreparedImageWork` | 6 |
| `SEAElkiesOriginalImageInputs` | 9 |
| `SEAElkiesConstructedImageWork` | 7 |
| `SEAElkiesFreshImageRuntime` | 7 |
| **Total** | **67** |

The complete homogeneous-kernel package **3d.2b** is now
[source-closed in 40 audited endpoints](SEA_ELKIES_HOMOGENEOUS_WORK.md).
It retains the original full kernel through every component, derives raw
coefficient/counter bounds and proves the complete arithmetic and field
meaning, with separate finite and zero-Z cases. The [complete signed
row](SEA_ELKIES_SIGNED_ROW_WORK.md) is now source-closed in 40 endpoints.
The [complete half scan](SEA_ELKIES_HALF_SCAN_WORK.md) is now also
source-closed in 49 endpoints. Eager recursive splits are now [source-closed
in 76 endpoints](SEA_ELKIES_EAGER_RETRY_WORK.md) at 2 GiB. Next finish
**3d.4**, the checked wrapper, then the complete Elkies attempt.

The five coarse mathematical gates remain Elkies, Atkin, the SEA
controller/fallback, auxiliary-prime bounds and final complexity
substitution. These are mathematical algorithm and bit-work proofs;
literal AST/compiler, allocator and wall-clock verification is outside
their stated scope. Protocol/recovery files were preserved. Permanent
individual audits retain all 67 names. The temporary aggregate query was
removed after its exact hash was checked, and the self-contained receipt
retains that evidence. The [preceding 27-endpoint core receipt](benchmarks/sea-elkies-image-source-checkpoint.json)
is a historical checkpoint.
