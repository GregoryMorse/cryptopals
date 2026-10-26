# Polynomial Euclid, inverse and complete arithmetic work

A6c.2 closes **70 exact theorem endpoints in eight modules**. They cover
the actual polynomial Euclid and extended-Euclid remainder chains,
every coefficient update including the terminal discarded coefficient,
the plain gcd's final monic normalization, nonunit rejection, both final
inverse guards and complete arithmetic budgets. All new modules and
axiom audits use **2,048 MiB**.
The combined current-source audit passes **5,352 exact endpoints** across
**2,125 local modules**, with all **2,132 main pins** current and standard
axioms only. The polynomial-work family now has 908 endpoints at 2 GiB after A6d.1c.2b.

The domain is canonical low-first coefficient arrays over a prime field.
The plain gcd includes zero inputs. The complete modular inverse uses a
nonconstant canonical modulus, which may be nonmonic; the value may be
zero, longer than the modulus, coprime or noncoprime. This is deterministic
algebra, with no sampling or probability premise. Scalar inverses are
computed by the existing proved manual Euclidean routine.

The [proof receipt](benchmarks/schoof-euclid-work-proofs.json) records
all exact theorem names, dependencies and current source pins. The
[native receipt](benchmarks/schoof-euclid-work-checks.json) records the
supplementary source checks.

## Sharp coefficient lengths

Write the source state as `(oldR, right, oldC, coefficient)`. For the
initial inverse state `(modulus, value, [], [1])`, put

```text
N = max(length(value), length(modulus)+1).
```

Lean proves that the following potential holds initially and after every
actual update:

```text
length(oldC)       + length(right) <= N
length(coefficient) + length(oldR) <= N.
```

The exact quotient length is at most
`max(0, length(oldR)-degree(right))`. If the dividend is initially shorter
than the divisor, the quotient is empty and the source swaps them; the
potential still holds. Otherwise, subtracting the divisor degree from
the product length gives the same bound. The generated coefficient
product satisfies

```text
length(quotient * coefficient) + length(right) <= N.
```

Negation and padded addition preserve that bound. Every stored remainder,
coefficient, normalized product and discarded terminal coefficient has
length at most `N`. No per-iteration length factor is added. Raw
convolution, every Karatsuba child and all signed recombination prefixes
use the already proved [A6b envelopes](SCHOOF_KARATSUBA_WORK.md).

The generated execution computes its quotients and updates itself, then
proves that its result has the existing `SourceInverseTrace`. A caller
does not provide a successful trace, iteration schedule or height
certificate. There are at most `length(value)` iterations and exactly
one more recorded state, including the final state with empty right
remainder. The plain gcd projects the same source remainder chain and
charges only its executed divisions and terminal normalization.

## Algebraic results and literal guards

The generated terminal polynomial is the exact mathematical gcd before
monic scaling. Its coefficient satisfies the source Bézout congruence.
Canonical representation proves that the native `length == 1` terminal
test is equivalent to a unit gcd. Thus the complete inverse returns a
value exactly for unit inputs, and rejects nonunit inputs.

After computing the terminal scalar inverse, the source scales its
coefficient, reduces it modulo the original modulus and verifies:

```text
remainder(value * result, modulus) == [1]
quotient * modulus + remainder == product.
```

Both are literal canonical array equalities. The first follows from the
generated Bézout invariant; the second follows from the source division
reconstruction and canonical representation uniqueness. The proofs also
cover nonmonic positive-degree moduli. Every returned result has an
explicit polynomial inverse certificate. The ordinary gcd's computed
monic output equals `sourceMonicGcd` on its canonical input domain.

| Module | Endpoints | Result |
| --- | ---: | --- |
| [SchoofPolynomialArrayBounds](../lean/SchoofPolynomialArrayBounds.lean) | 16 | Exact padded-add length; normalized product/difference bounds; quotient and short-dividend cases; sharp coefficient potential and its preservation. |
| [SchoofPolynomialArithmeticWork](../lean/SchoofPolynomialArithmeticWork.lean) | 11 | Native negation and padded-add charges, temporary bit bounds, complete guarded Karatsuba cost and uniform coefficient-update budget. |
| [SchoofPolynomialEuclidExecution](../lean/SchoofPolynomialEuclidExecution.lean) | 8 | Generated terminating source trace, gcd, iteration/state counts, every state's potential and canonical arrays, including terminal data. |
| [SchoofPolynomialEuclidWork](../lean/SchoofPolynomialEuclidWork.lean) | 10 | Actual scalar inverses/divisions, full per-stage costs, total plain/extended loop budgets and all initial-state sizes. |
| [SchoofPolynomialInverseCertificate](../lean/SchoofPolynomialInverseCertificate.lean) | 8 | Exact unit/singleton equivalence, generated coefficient congruence, general nonmonic scaling and both literal final guards. |
| [SchoofPolynomialInverseWork](../lean/SchoofPolynomialInverseWork.lean) | 6 | Complete post-loop arithmetic/comparison work, scalar normalization, reconstruction sizes and finalization cost. |
| [SchoofPolynomialInverseExecution](../lean/SchoofPolynomialInverseExecution.lean) | 7 | Computed scalar witnesses, full success/rejection execution, unconditional total work bound on the canonical domain, unit iff success and every returned inverse certificate. |
| [SchoofPolynomialGcdWork](../lean/SchoofPolynomialGcdWork.lean) | 4 | Plain gcd's final monic normalization, exact existing source result and complete gcd budget. |

## Explicit cost model

The model is the same conservative combined-input-bit arithmetic charge
used in [A6a](SCHOOF_COEFFICIENT_WORK.md), [A6b](SCHOOF_KARATSUBA_WORK.md)
and [A6c.1](SCHOOF_QUOTIENT_WORK.md). It includes the reached integer
operands, native leaf policies, normalization, loop administration,
trimming and all discarded updates. It does not model native allocation,
garbage collection, compiler output or wall time.

For `p < 2^b` and length cap `n`, define:

```text
w(b,n) = 5*bitlength(n) + 2b + 4
M(b,n) = 64*(n+1)^2 * (2*(2*w(b,n)+1)^2+6)
         + 2n*((w(b,n)+b+1)^2+2) + 1
L(b,n) = n*((b+2)^2+(2b+1)^2+5)+2
A(b,n) = n*((2b+1)^2+(2b+2)^2+6)+2
E(b,n) = 2n*(2*(b+1)^2+1)+1.
```

`M` bounds complete normalized source multiplication, including its
unbalanced schoolbook fallback. `L` and `A` bound negation and padded
addition. `E` bounds array comparison, conservatively charging complete
arrays even when a native mismatch would return early. For each compared
pair, the sum of the two separate operand charges bounds the joint
comparison charge, with the factor two proved explicitly.

Let `I(b)` be the proved manual scalar inverse budget, `U` and `F` the
row/factor budgets in [A6c.1](SCHOOF_QUOTIENT_WORK.md), and put

```text
D(b,n) = n*(F(b)+(n+1)*U(b)+8)
         + n*(2*((2b+1)^2+2)+4) + I(b)+9
R(b,n) = D(b,n)+M(b,n)+L(b,n)+A(b,n)+8
W       = 2N+1
T(b,N) = I(b)+3*M(b,W)+2*D(b,W)+A(b,W)+2*E(b,W)+10.
```

The complete modular inverse has work at most

```text
length(value)*R(b,N) + T(b,N) + 4.
```

This holds for every canonical input in the stated domain, including
nonunit rejection. The successful path charges the terminal manual scalar
inverse, scaling, both source divisions and their scalar inverses, product,
reconstruction and both checks. The nonunit path charges every preceding
operation, the final discarded coefficient update and terminal rejection.

The complete plain gcd has work at most

```text
length(right)*(D(b,N)+2) + I(b)+M(b,N)+8,
N = max(length(right), length(left)+1).
```

The zero-gcd branch stays empty and incurs its terminal charge. Its
projection does not count extended coefficients as executed by the plain
native gcd. These are explicit universal bounds for the implemented
arithmetic routes, not a claim of optimal asymptotic Schoof/SEA complexity.

## Independent native source checks

The [checker](../scripts/check_schoof_euclid_work.py) passes **804 input
pairs**, including exhaustive short canonical inputs over fields of size
2 and 3, nonmonic inputs, initial short dividends, zero values, forced
common factors and larger fields through 127 bits. Modulus degrees reach
97, crossing the actual Karatsuba threshold.

Unchanged production functions, source-instrumented copies and an
independent loop model agree on every primitive call, all four reached
state arrays, final discarded coefficients, literal guards and outputs.
C# runs exact source slices in an isolated offline .NET project. The
checks observe **526 unit successes**, **278 nonunit rejections**,
**3,289 extended iterations** and **4,093 complete extended states**.
Every reached canonical array, sharp length potential, raw product size
and complete arithmetic budget passes. The separate native division,
Karatsuba and manual inverse models are composed rather than replaced
with a faster reference implementation. Python's built-in inverse is
used only as an independent test reference; both production routes and
Lean use the manual inverse.

```text
python scripts/check_schoof_euclid_work.py
python scripts/check_mathematical_proofs.py --refresh
```

A6c.3 subsequently closes cached Newton and full fast-reducer/verification/
dispatch work; see [the final map](SCHOOF_FAST_REDUCTION_WORK.md).
A6d.1 preparation is subsequently closed by
[complete weighted memo composition](SCHOOF_WEIGHTED_DIVISION_WORK.md).
The remaining curve-counter/controller (A6d.2) and selected-prime/degree
(A6e) gates have [eight remaining executable substeps](SCHOOF_COUNTER_COST_GAPS.md).
The full remaining coefficient-bit complexity obligation stays explicit.
