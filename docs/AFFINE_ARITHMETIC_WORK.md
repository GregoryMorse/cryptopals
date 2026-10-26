# Euclid coefficient growth and affine arithmetic bit work

Checkpoint: 2026-10-26. This quantitative extension of M13 adds **68 exact
endpoints** in nine modules. It reuses the [83 functional affine
endpoints](AFFINE_GROUP_ARITHMETIC.md). Every new source compiles without
diagnostics on Lean 4.35.0-rc3 with `-M 2048`. The combined audit passes
**5,450 exact endpoints** across **2154 local modules**; all **2,161 pinned
input hashes** match. Only `propext`,
`Quot.sound` and `Classical.choice` occur. Every new source/audit target
and family query use `-M 2048`; retained dependency caps are unchanged.

See [the exact quantitative receipt](benchmarks/affine-arithmetic-work-proofs.json)
and [the combined receipt](benchmarks/mathematics-first-proofs.json).

The new result closes the gap between counting group operations and
bounding the integer arithmetic inside those operations. It introduces
no distribution hypothesis and requires no sampled success certificate.

## Exact proof map

| Module | Endpoints | Result |
| --- | ---: | --- |
| `EuclidCoefficientInvariant` | 8 | Opposite coefficient signs and a conserved weighted absolute value bound every coefficient and quotient/product temporary by the modulus. No primality or coprimality is required. |
| `EuclidInverseTrace` | 11 | The program generates its complete state trace, including the terminal guard. It refines the existing inverse loop, preserves all bounds and has logarithmically many states. |
| `EuclidInverseWork` | 9 | Bound every state/temporary bit width, each actual arithmetic round, complete Euclid work and input/output normalization by explicit cubic budgets. |
| `EuclidSourceExecution` | 7 | The actual quotient/product/subtract source update equals the remainder update, including signed integer meaning. Its instrumented execution returns the same inverse result and the exact projected work. |
| `AffineIntegerHeight` | 12 | Bound unreduced slope numerators, denominators, inverse products, output formulas and the curve-equation expression. The raw coefficient magnitude is an explicit parameter. |
| `AffineFormulaFootprint` | 2 | Every catalogued input and partial expression in both affine slope branches fits a common magnitude and bit-width envelope. |
| `AffineArithmeticWork` | 7 | Charge the explicit 22-operation formula catalogue, including vertical-test reduction and both slope branches, plus manual Euclid and administration. Derive the cubic group-addition budget. |
| `AffinePointWork` | 4 | Compute the cost projection on actual curve points using the manual inverse program. Infinity, vertical addition, finite addition and negation all meet their uniform budgets. |
| `AffineScalarWork` | 8 | Compose data-dependent costs through both signed scalar branches and every reached group state, including the final doubling. Prove the complete polynomial arithmetic-core budget and the published 128-bit instance. |

## Sharp Euclid invariant

For modulus `p > 0`, normalized input `v mod p`, and initial coefficients
`oldS = 1, s = 0`, every reached state satisfies

```text
oldS*s <= 0
abs(oldS)*r + abs(s)*oldR = p
oldR, r, abs(oldS), abs(s) <= p
```

The source computes `q = oldR // r` and updates the coefficient to
`oldS - q*s`. Opposite signs imply

```text
abs(oldS - q*s) = abs(oldS) + q*abs(s)
```

The weighted invariant is preserved by the exact source remainder
`oldR - q*r`. Consequently, even the intermediate `q*s` has absolute
value at most `p`. This covers zero inputs and noncoprime/composite
moduli as well as successful prime-field inversions. The result is a
proof for all reached states, not just the returned inverse.

## Explicit elementary work model

Each primitive arithmetic charge is
`(bits(left) + bits(right) + 1)^2`. Euclid rounds explicitly charge quotient division,
quotient/remainder multiplication and subtraction, coefficient
multiplication/subtraction, the loop check and administration. Source
wrapper normalization and sign handling are charged too.
A normalized remainder is one arithmetic primitive in this model,
including its sign correction. These charges are not a literal count of
Python/C# helper calls or bigint-library instructions.

For `p < 2^B`, put `C(B) = (2B+1)^2`. The Euclid loop budget is

```text
E(B) = (2B+1)*(6*C(B)+12)+1
     = 6*(2B+1)^3 + 12*(2B+1)+1
```

The normalized inverse-wrapper budget is
`I(B) = E(B) + 3*C(B) + 3*(B+1) + 20`.
This wrapper theorem takes an input at most `p`. An arbitrarily large
original integer also incurs its own initial normalization cost. In the
affine projection, the inverse input is canonical and the raw denominator
reduction is charged separately in the formula catalogue.

For canonical coordinates and `abs(a) <= p`, every unreduced affine
operand and partial expression is bounded by `8*(p+1)^3`, hence fits
within `3B+4` bits. The formula catalogue conservatively charges **both**
slope branches. It includes the addition and modular reduction in the
vertical-point test; that branch is charged explicitly even when it
returns infinity before inversion.

The resulting affine group-addition budget is

```text
A(B) = I(B) + 22*(6B+9)^2 + 8*(B+1) + 20
     = 48*B^3 + 876*B^2 + 2459*B + 1855
```

For a signed scalar with `N = bit_length(abs(scalar))`, the complete
arithmetic-core projection is at most

```text
2*N*A(B) + 3*N^2 + 12*N + 4*B^2 + 5*B + 6
```

Thus the bound is `O(N*B^3 + N^2)`. The recurrence uses the actual
accumulator/addend dynamics, includes negative-point normalization and
charges the final doubling. It receives no successful execution trace
or cost-bound premise for group addition: the group-call bound is
derived from the manual arithmetic projection.

For the published field, `B = 128` is proved sufficient. Euclid states
and coefficient temporaries fit 128 bits, and the affine footprint fits
388 bits. The published curve's raw coefficient `-95051` meets the
coefficient-height hypothesis; a proved curve equality transports its
actual points into the resource theorem.

## Scope

These are mathematical elementary bit-work charges. They do not assert
native CPU time, memory allocation, or a particular bigint library's
implementation complexity. The original scalar-core projection excludes
the API membership checks. The [32-endpoint signed-input extension](AFFINE_SIGNED_INPUTS.md)
now bounds those checks and composes complete validated addition/scalar
budgets. Both raw coefficient heights are explicit; arbitrary rejected
coordinates retain their own comparison width.
Compiler/ABI, packet/oracle execution and
historical P-256 propagation remain separate obligations. None of those
delegated parent rows closes from this quantitative receipt.
