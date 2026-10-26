# Explicit affine formulas and signed scalar arithmetic

Checkpoint: 2026-10-26. This is follow-on mathematical gate M13, extracted
from mixed row 35's native curve-arithmetic boundary after the original
twelve scoped mathematical tasks closed. It adds **83 exact endpoints**
in nine modules. Every source compiles without diagnostics under Lean
4.35.0-rc3 with `-M 2048`. The combined current-source audit passes **5,212 exact endpoints** across
**2093 local modules**, with all **2100 pinned input hashes** matching.
Only `propext`, `Quot.sound` and `Classical.choice` occur. Each new source
and audit target and its relevant query family use `-M 2048`; retained dependency
caps are unchanged. See [the exact M13 receipt](benchmarks/affine-group-arithmetic-proofs.json).

## Exact proof map

| Module | Endpoints | Result |
| --- | ---: | --- |
| `AffinePointArithmetic` | 9 | Explicit identity, vertical, tangent and secant branches equal the actual short-Weierstrass group law. Equal x coordinates imply equal or opposite ordinates. Branch tests establish every required nonzero denominator. Negation and injective point encoding are included. |
| `AffineManualInverse` | 8 | The handwritten extended-Euclid program succeeds exactly on nonzero prime-field denominators, rejects zero and supplies mathematical division. Signed input normalization is exact. No successful inverse is an input premise. |
| `AffineManualAddition` | 10 | Compose manual inversion with every actual affine branch. All valid points return their exact group sum without rejection. Closure, opposite points, commutativity and associativity follow for the computed program. |
| `BinaryScalarLoop` | 7 | The unfuelled right-to-left binary loop returns the exact represented scalar sum from any reached accumulator/addend. Python's bit test and shift and C#'s parity test agree. Termination is intrinsic to the remaining scalar. |
| `AffineScalarArithmetic` | 10 | Complete natural/signed scalar programs through manual affine addition, including zero, negative scalars, infinity and reached-point validity. Addition and scalar-composition laws are proved. |
| `AffineCanonicalCoordinates` | 19 | Canonical integer coordinates preserve equality; signed Python modulo and normalized C# remainder agree. Explicit add/subtract/multiply/negate and curve-polynomial expressions have exact field meaning. The published coordinate key is the same representation. |
| `BinaryScalarCounts` | 3 | Instrument the actual loop, including the final doubling. Its returned value matches the original program, with exactly `scalar.size` rounds and at most `2*scalar.size` group-addition calls. |
| `CanonicalScalarArithmetic` | 10 | The complete scalar loop on canonical integer coordinates has the same exact signed result and computed operation count. Every output is canonical; field-coordinate and integer-coordinate routes agree. |
| `AffineCoordinateValidation` | 7 | The actual canonical-coordinate equation guard is equivalent to representing a curve point on a nonsingular curve. Accepted raw inputs therefore supply all point hypotheses; complete addition and signed scaling return accepted canonical outputs. |

## Mathematical domain

The curve is `y^2 = x^3 + a*x + b`. The formula theorem works for the
group of nonsingular points over a field. The manual inverse and integer
coordinate programs use `ZMod p` with a certified prime `p`. To turn the
source's equation-only membership guard into a point, the source curve
must be nonsingular, stated as `IsElliptic`. Existing certificates supply
this condition for the published curves. No characteristic or nonzero
denominator assumption is hidden in an accepted branch.

The vertical branch tests equal x coordinates and opposite ordinates,
including a point with zero ordinate added to itself. Otherwise equal
x coordinates force equal ordinates, so the tangent denominator is
nonzero. Distinct remaining points have nonzero secant denominator.
The source slope with both differences reversed equals Mathlib's slope.
The source ordinate formula also has the exact group sign.

The scalar loop includes the source's last doubling even when no scalar
bits remain afterwards. Its invariant is the encoded value
`accumulator + remainingScalar • addend`. Every reached addition is on
valid points, so manual inverse rejection cannot occur. Negative scalars
first negate the point and then use the natural loop. Canonical integer
coordinate keys preserve exactly the same equality as the group points.

This is algorithmic mathematical verification of the manual route.
Field operations represent explicit modular arithmetic, with signed
normalization and elementary expression bridges proved. It does not
interpret a literal Python/C# AST, compiler, bigint implementation, ABI
or allocation/runtime behavior. The original operation bound counts group calls.
The [68-endpoint quantitative extension](AFFINE_ARITHMETIC_WORK.md) now
bounds the Euclidean coefficients and temporaries sharply, proves cubic
inverse bit work, bounds unreduced affine operands and composes the signed
scalar arithmetic-core polynomial budget. It includes vertical-test
normalization and the final doubling, in an explicit elementary work
model. The [32-endpoint signed-input extension](AFFINE_SIGNED_INPUTS.md)
now proves exact rejection for arbitrary signed raw coordinates and
bounds the API membership checks too, including the negative recursive
guard. Native CPU/ABI remains separate.

## Host arithmetic checks and correction

`python scripts/check_affine_arithmetic_routes.py` passes:

- 1,815 pair additions, 848 signed scalar cases, 108 signed inverses and
  35 invalid-coordinate values in Python and C#.
- Complete finite point sets on six nonsingular small prime curves,
  including all 36,833 associativity triples; published-curve cases also
  cover base-order boundaries and positive/negative 32-bit scalars.
- Python reference and manual routes, with native `pow` disabled during
  manual execution, plus the actual C# Euclid route.
- Rejection of each invalid coordinate for scalar `-1`, `0` and `1`,
  including the Python manual route. The C# build and helper compilation
  pass; helper warnings are errors.

The checks found a real domain inconsistency: negative scaling negated
and normalized an invalid input before checking membership. On
`y^2=x^3+x+1` modulo 5, `(0,-1)` is noncanonical but scaling it by `-1`
previously returned `(0,1)`, while the Python manual route rejected it.
Python and C# now validate before sign handling, so all routes reject
the original invalid input consistently.

The [host receipt](benchmarks/affine-arithmetic-host-routes.json) pins the
tested sources, vectors and compiled assembly. These finite checks are
execution evidence alongside the universal mathematical proofs.

## Remaining boundary

This closes the additional pure group-arithmetic subgate only. Native
runtime/ABI equivalence and the mixed row's SHA/fault-predicate, oracle and
protocol composition remain delegated. Historical P-256 point-formula
propagation is a different algorithm and is not asserted by this gate.
No distribution hypothesis or probability budget is required by these
deterministic mathematical programs on their stated input domain.
