# Signed affine inputs and validation work

Checkpoint: 2026-10-26. This extension of mathematical gate M13 adds
**32 exact endpoints** in two modules. It closes two boundaries left by
the earlier proofs: arbitrary signed public coordinates, and the cost
of the API membership checks. Both sources compile without diagnostics
on Lean 4.35.0-rc3 with `-M 2048`. The combined audit passes **4,495 exact endpoints** across **1,920 local
modules** with all **1,927 pinned inputs** current. Only `propext`,
`Quot.sound` and `Classical.choice` occur. The new source/audit targets
and its relevant query family use `-M 2048`; retained dependency caps are unchanged.

See [the exact signed-input receipt](benchmarks/affine-signed-input-proofs.json)
and [the combined receipt](benchmarks/mathematics-first-proofs.json).

## Exact proof map

| Module | Endpoints | Result |
| --- | ---: | --- |
| `AffineSignedValidation` | 20 | Lossless conversion of accepted signed inputs to natural canonical coordinates; membership iff representation by a curve point; rejection of negative, oversized and off-curve coordinates; exact checked addition and both scalar signs. The explicit negative-scalar branch repeats membership after raw signed negation and equals the checked program on every signed input. |
| `AffineMembershipWork` | 12 | Bound every unreduced curve-equation operand, comparison and normalized remainder; retain arbitrary rejected inputs' own width; compose validated addition and signed multiplication with the existing manual arithmetic work bound. Both polynomial budgets are explicit. |

These build on [the functional affine route](AFFINE_GROUP_ARITHMETIC.md)
and [the manual arithmetic work bounds](AFFINE_ARITHMETIC_WORK.md).

## Exact signed domain

Raw inputs are `Option (Int × Int)`, with `none` representing infinity.
For a finite input `(x,y)`, the guard is precisely

```text
0 <= x < p and 0 <= y < p
and (y*y - (x*x*x + a*x + b)) mod p = 0.
```

The prime modulus is certified. The equivalence between this equation
guard and a curve point additionally requires a nonsingular curve,
expressed as `IsElliptic`; published curve certificates already supply it.
No field reduction is used to disguise a noncanonical input as acceptable.
Conversion to natural coordinates happens only after the guard. The
accepted conversion round-trips exactly, and signed infinity stays infinity.

The checked addition and scalar programs return the exact group result
on every represented point. On a nonsingular curve, they reject exactly
the inputs that fail their initial guard. In particular, zero and negative
scalars cannot bypass rejection of a negative or oversized coordinate.
Raw negation `(x, (-y) mod p)` represents the group negative. The source-shaped
negative-scalar branch includes the recursive call's second membership
check; that check succeeds for every accepted initial point. It returns
the same result as the complete signed program.

This formalizes the input ordering corrected in the earlier Python/C#
arithmetic pass. Its [host regression receipt](benchmarks/affine-arithmetic-host-routes.json)
checks each invalid coordinate with scalars `-1`, `0` and `1`; the Lean
theorems cover every integer scalar and signed input, not only those cases.

## Complete validation cost

Use the same elementary charge as the arithmetic-core proof:
`(bits(left) + bits(right) + 1)^2` for a primitive arithmetic operation.
A normalized remainder includes sign correction in this model. Comparison
charges conservatively include all four range comparisons, even when the
actual guard short-circuits earlier. After successful range checks, the
catalogue contains the eight arithmetic operations computing/reducing the
residual and the final comparison to zero. Every input to those operations,
including partial sums and the normalized remainder, is proved bounded.

For `p < 2^B`, canonical coordinates, `abs(a) <= p` and `abs(b) <= p`,
the uniform membership budget is

```text
M(B) = 4*(2B+1)^2 + 9*(6B+9)^2 + 7
     = 340*B^2 + 988*B + 740.
```

This also covers infinity. If a raw coordinate is outside the canonical
range, the projection charges comparisons only: it never evaluates the
curve polynomial. If arbitrary raw coordinates and the modulus fit in
`R` bits, their guard cost is bounded by

```text
4*(2R+1)^2 + 9*(6B+9)^2 + 7.
```

Keeping `R` separate is necessary: rejection of an arbitrarily large
integer does not have a field-width-only cost bound.

With the existing core addition budget `A(B)` and signed scalar-core
budget `S(B,N)`, the validated budgets are

```text
addition: 3*M(B) + A(B)
        = 48*B^3 + 1896*B^2 + 5423*B + 4075

signed multiplication: 2*M(B) + S(B,N)
        = S(B,N) + 680*B^2 + 1976*B + 1480.
```

Addition conservatively includes both initial membership checks and the
result check, even on early-return branches. Scalar multiplication counts
the initial check and, for a negative scalar, the second check after
negation. Every internal group operation and the final doubling are
already included in `S`. The full scalar bound remains
`O(N*B^3 + N^2 + B^2)` in this explicitly defined elementary work model.

## Remaining boundary

These are deterministic mathematical correctness and work theorems.
They require no sampling law or probability assumption. They do not
interpret a literal Python/C# AST, native bigint implementation, ABI or
CPU timing. Protocol/oracle composition, historical point propagation
and cryptographic distribution hypotheses remain delegated. This
extension closes no mixed parent row by itself.
