# Bézout validation mathematics

Source checkpoint: **2026-11-04**. The raw-divisor division and raw-initial
extended-Euclid foundations have **14 checked endpoints in four modules**,
zero source diagnostics and exact-name standard-axiom checking at **2048 MiB**,
**Lean 4.35.0-rc3**. The [source receipt](benchmarks/sea-bezout-raw-source-checkpoint.json)
pins every name, axiom set, source/audit hash and direct compiler result.
Combined registration is pending. This does not close the two external
Bézout certificates or the full inverse/validation wrapper.

Raw monic kernel interiors are allowed. For each actually reached division
update, the quotient factor and old remainder cell are canonical, while
the divisor coefficient has only its original signed bit bound. This derives
the pre-modulo product/difference envelope and prices the same generated
trace as the established divider. Every updated remainder cell stays
canonical. The reached row/pop counts give a complete dynamic-loop bound.

The monic division wrapper proves the manual leading inverse is one and
includes initial dividend normalization, quotient allocation, all division
rows, actual trim checks and final quotient normalization. Its output has
the existing source quotient/remainder meaning and canonical short remainder.
No canonical-divisor hypothesis is substituted for the original raw input.

The extended-Euclid theorem prices every coefficient update, including the
last discarded one. Canonical coefficients and the existing length potential
are preserved without canonical original modulus coefficients. The actual
entry state `modulus,value,[],[1]` has a bound derived from its original
dimensions and raw coefficient heights. No successful inverse, supplied
execution transcript, intermediate envelope or caller potential is required
for that entry theorem. The value may be longer than the modulus degree,
as happens with a cubic against a degree-one or degree-two kernel.

| Module | Checked endpoints |
| --- | ---: |
| `SEABezoutRawRowWork` | 3 |
| `SEABezoutRawDivisionLoop` | 3 |
| `SEABezoutRawDivisionWork` | 4 |
| `SEABezoutRawEuclidWork` | 4 |

Next compose the inverse's terminal nonunit/unit guard, scalar normalization,
raw-modulus reduction and its internal fast reconstruction checks. Then price
and prove both independent **external** schoolbook certificates separately;
the inverse's own checks do not replace them. Fresh division-polynomial
membership and all later [ordered packages](PURE_MATH_NEXT.md) remain open.

The bit-work model treats signed normalized modulo as one arithmetic
primitive, consistently with the reused divider. No literal AST/compiler,
library, allocator, wall-clock or new native-execution verification is claimed.
Permanent individual audits retain all 14 names; the temporary aggregate
query was removed after its hash was checked, and its evidence is retained
in the self-contained receipt.
