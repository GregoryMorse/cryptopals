# Reduced integer projective ladder

Checkpoint: 2026-10-25. Mathematical gate **M14** extracts the reduced-integer
ladder boundary from mixed parent rows 20–21. It adds **32 exact endpoints**
in three modules, all compiled without diagnostics under Lean 4.35.0-rc3
with `-M 2048`. The combined audit passes **3,942 exact endpoints** over **1,396 local
modules** with all **1,403 pinned inputs** current. Only `propext`,
`Quot.sound` and `Classical.choice` occur. New source/audit targets and
each exact query use `-M 2048`; retained dependency caps are unchanged.

See [the exact M14 receipt](benchmarks/projective-integer-ladder-proofs.json)
and [the combined receipt](benchmarks/mathematics-first-proofs.json).

## Exact proof map

| Module | Endpoints | Result |
| --- | ---: | --- |
| `ManualModularPower` | 9 | The actual accumulator-style reduced square-and-multiply loop denotes ordinary field power. Its output is canonical, equals signed integer power reduced modulo the prime, and agrees with the existing recursive reference program. Instrumented execution refines the same loop, takes exactly `exponent.size` rounds and at most twice as many modular products, including the last squaring. |
| `ProjectiveIntegerLadder` | 18 | Every reduced integer doubling, differential addition, conditional swap, complete bit fold and final manual Fermat power agrees with the existing field program. Every output coordinate is canonical. Signed scalar acceptance/rejection is exact, and the schedule contains exactly the requested number of bits. |
| `ConcreteProjectiveIntegerLadder` | 5 | Compose the integer route with the already-proved complete base-group and quadratic-twist geometry. The published field width is 128; every admitted scalar, repeated subgroup wraparound, infinity encoding and arbitrary signed input coordinate are covered. |

These compose existing geometry rather than replacing it with numerical
checkpoints. The field-state theorem has no successful-step, denominator
or curve-membership premise: it relates the two computed programs even
on degenerate projective states. Geometric interpretation then uses the
existing curve-specific theorems and their precise domains.

## Mathematical programs

The manual power program starts with `accumulator = 1 mod p`, reduces its
signed base and repeatedly executes

```text
if the remaining exponent is odd:
    accumulator = accumulator * base mod p
base = base * base mod p
remaining exponent = remaining exponent // 2.
```

The invariant is `accumulator * base^remainingExponent`. The loop includes
its final squaring, and terminates intrinsically because a positive
exponent decreases on division by two. The canonical-output proof handles
zero exponent and zero base too. The reference recursive modular-power
program is an additional proved route, not an opaque primitive in this
proof program.

The projective program stores two pairs of natural canonical coordinates.
Its doubling uses the actual separately reduced `x*x` and `z*z` values;
differential addition includes the reduced inner square. Conditional swaps
occur before and after both arithmetic updates, in source order. Every
square and the final power `z^(p-2)` use the manual accumulator program.
Signed raw input coordinates are normalized before initialization.

Over a certified prime modulus, importing the entire final integer state
gives exactly the field ladder's final state. This holds for any coefficient,
input, natural scalar and configured width. It does not infer geometric
scalar multiplication from a truncated scalar. The checked entry accepts
exactly

```text
0 <= scalar < 2^bit_length(p).
```

For the published base point, the checked result is exactly the canonical
integer encoding of its scalar multiple's x coordinate, with infinity
encoded as zero. The theorem covers every accepted scalar, not only the
published fixture. For each coordinate with no base-curve lift, the
existing twist theorem supplies an actual twist point; the integer route
matches every bounded scalar multiple of that point. Its sign convention
and coordinate translation come from the existing proved twist geometry.

## Python and C# arithmetic routes

Python exposes `MontgomeryCurve.ladder(u, scalar, manual=True)`. C# now has
the matching parameterized `MontgomeryCurve` arithmetic class with
`Ladder(u, scalar, manual: true)`. Both use their existing handwritten
modular-power routine throughout. The efficient default power route is
preserved. Existing published-field C# callers retain `Curves.Ladder`;
`Curves.LadderManual` exposes the manual counterpart.

Run `python scripts/check_projective_arithmetic_routes.py`. Its independent
reference uses full affine group addition after the proved Montgomery
shift or twist scaling, rather than a second projective implementation.
The pinned [host receipt](benchmarks/projective-arithmetic-host-routes.json)
passes:

- 7,252 projective/affine cases in both languages and both power routes.
- Every canonical input and every accepted scalar on eight nonsingular
  small prime-field curves, plus negative and 4,096-bit raw coordinates.
- Published-field order boundaries, maximum-width scalars, zero and infinity
  encodings; both C# published wrappers are checked too.
- 695 signed modular-power cases and 45 rejected scalar values, with
  invalid modular-power domains checked separately.
- Python manual execution with native `pow` disabled; C# and its reflection
  harness compile with no warnings or errors.

The existing affine regression also passes 1,815 additions, 848 signed
scalar cases, 108 signed inverses, 35 invalid-coordinate values and all
36,833 small-curve associativity triples after the helper change.

## Remaining boundary

This closes deterministic projective arithmetic and its manual power
route. It does not close parent rows 20–21: composing actual coordinate
selection, acceptance predicates and returned host candidates remains in
the separate workstream. No protocol, oracle, security distribution or
recovery claim is added. Native AST/compiler/ABI equivalence and physical
resource limits are outside these mathematical program theorems. The
power counts are arithmetic-operation counts, not a native CPU-time bound.
