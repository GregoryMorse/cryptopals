# Schoolbook quotient reduction and division bit work

A6c.1 closes **73 exact theorem endpoints in seven modules**. The proofs
cover the actual descending reduction loop and the dynamically trimmed
nonmonic division loop, including their reached operands, exact counts
and complete per-call arithmetic budgets. All seven modules and their
axiom audits use the **2,048 MiB** cap.
The combined current-source gate passes **4,843 exact endpoints** across
**2,004 local modules**, with all **2,011 main pins** current and standard
axioms only. The arithmetic family now contains 551 endpoints at 2 GiB after A6d.1b.1-2.

This is deterministic polynomial arithmetic. The scope is a positive
modulus for coefficient/work bounds and a prime field for division and
polynomial-remainder correctness. The scalar inverse is computed by the
existing proved manual Euclidean algorithm. No cryptographic distribution
or successful external execution is a premise of the work theorem.

The [proof receipt](benchmarks/schoof-quotient-work-proofs.json) records
every endpoint, its axiom dependencies and current source pins. The
[native check receipt](benchmarks/schoof-quotient-work-checks.json) pins
the supplementary Python/C# checks.

## Exact source loops

Python's [`_PolynomialQuotient._reduce_schoolbook`](../Python/Set8/schoof.py)
maps each input coefficient modulo `p` and retains high zero cells.
C#'s `TorsionRing.ReduceSchoolbook` in [Schoof.cs](../CSharp/Set8/Schoof.cs)
also trims those cells before entering the loop. Both visit descending
indices down to the modulus degree, skip a zero leading coefficient,
update only the lower row and truncate the array after the sweep. The
proofs retain the stale high cells and distinguish the two preparation
policies. They prove both policies return the same canonical polynomial
remainder; they do not equate their visit counts.

Ordinary division uses Python's
[`_divide_with_inverse`](../Python/Set8/division_polynomials.py) and C#'s
`PolynomialField.Div`. Both normalize the dividend, allocate a fixed zero
quotient, compute each factor from the current top coefficient, update
the entire divisor row and pop all high zero cells. Lean proves that
the generated report's quotient/remainder pair equals the existing
source-shaped division model. Its quotient positions strictly decrease,
remain within the allocated array, and are written once. The theorem
`manual_route` obtains the inverse and its law from `manualInverseInt`.

The divisor is nonempty, canonical and has a nonzero leading field
coefficient. It may be nonmonic. Empty dividends, constant divisors,
short dividends, zero rows and arbitrary signed dividend coefficients
are included. The prime-field inverse always exists on this domain;
composite-modulus nonunit rejection belongs to A6c.2.

| Module | Endpoints | Result |
| --- | ---: | --- |
| [SchoofTrimWork](../lean/SchoofTrimWork.lean) | 9 | Literal trailing-zero pop loop; exact result, pops, checks and length difference. |
| [SchoofCanonicalCoefficients](../lean/SchoofCanonicalCoefficients.lean) | 14 | Canonical states and partial rows; sharp pre-modulo product/subtraction bounds and bit widths. |
| [SchoofSubtractionRowWork](../lean/SchoofSubtractionRowWork.lean) | 8 | Generated reached-cell operations; exact row size, valid indices, factor and row arithmetic charges. |
| [SchoofReductionSweepWork](../lean/SchoofReductionSweepWork.lean) | 8 | Exact source result, outer visits, active rows, updates, canonical state, unchanged array length and whole-loop cost. |
| [SchoofDivisionLoopWork](../lean/SchoofDivisionLoopWork.lean) | 14 | Exact source quotient/remainder, row/update counts, telescoping pops, checks, decreasing offsets, canonical states and full loop cost. |
| [SchoofDivisionWrapperWork](../lean/SchoofDivisionWrapperWork.lean) | 8 | Arbitrary signed input normalization, complete manual-inverse/allocation/final-normalization budget and computed-inverse route. |
| [SchoofReductionWrapperWork](../lean/SchoofReductionWrapperWork.lean) | 12 | Both actual preparation/finish policies, equality of canonical remainders and complete per-call reduction budget. |

## Operands and cost model

For canonical cells `0 <= v,l,c < p`, Lean proves

```text
abs(l*c) < p^2
abs(v-l*c) < p^2.
```

Thus, when `p < 2^b`, every stored cell has at most `b` bits and both
unreduced temporaries have at most `2b` bits. This applies at every
generated row operation; a caller does not supply a trace or temporary
height certificate.

As in A6a/A6b, one integer arithmetic primitive has charge

```text
charge(x,y) = (bitlength(abs(x)) + bitlength(abs(y)) + 1)^2.
```

Signed normalized modulo is one such primitive. An update charges
multiplication, subtraction, modulo and seven administration units. A
factor charges multiplication, modulo and four units. Row/control checks,
zero skips, successful pops, quotient allocation and coefficient
normalization are separate. This is an explicit conservative arithmetic
model, not a claim about .NET/Python allocation, compiler output or wall
time.

Put `n = input length`, `d = divisor degree`, and let `a` bound each raw
input coefficient's absolute bit length. Define

```text
U = (2b+1)^2 + 2*(3b+1)^2 + 7
F = (2b+1)^2 + (3b+1)^2 + 4
R = F + (d+1)*U + 8
A = (a+b+1)^2 + 2
C = (2b+1)^2 + 2.
```

For a prepared quotient modulus, either reduction policy costs at most

```text
n*A + max(0,n-d)*(d*U+4) + n + d*(C+1) + 5.
```

The bound includes initial normalization/trimming, every reached row,
the source's skipped zero rows, truncation and final
normalization/trimming. The constructor's one-time inverse and monic
modulus preparation are outside this **per-call prepared reduction**
bound; lifecycle composition belongs to A6c.3/A6d.2.

For ordinary division, the complete per-call bound is

```text
max(0,n-d)*R + n*(A+C+4) + inverseBudget(b) + 9.
```

Here `inverseBudget` is the already proved cubic bound in
[EuclidInverseWork](../lean/EuclidInverseWork.lean), including its signed
coefficient intermediates and normalization. This division bound includes
the one manual scalar inverse on every call.

If the normalized dividend has length `m` and the returned remainder
length `r`, exact loop identities are

```text
rows <= max(0,m-d)
updates = rows*(d+1)
pops + r = m
trim checks = pops + rows.
```

In particular, high-zero removal has a linear total cost. It is not
charged as a fresh full-array scan at every row. Reduction instead has
`visits = max(0,m-d)`, `active <= visits`, and `updates = active*d`;
Python's `m` retains mapped high zeros, while C#'s `m` is trimmed.

## Source checks and remaining mathematics

The [checker](../scripts/check_schoof_quotient_work.py) passes **2,176
cases**. It exhausts short signed dividends and small canonical divisors
over three small prime fields, then checks sparse/dense inputs, constant
and nonmonic divisors, high zero suffixes, degrees through 127 and signed
input coefficients through 255 bits over fields through 127 bits.

Original source functions, instrumented copies and independent array
models agree. C# uses exact method slices in an isolated offline .NET
harness. The checks observe **220,276 row updates per host**, **3,954
division rows** and **4,530 division pops**. The preparation policies have
different visit counts in **613 cases**, while their canonical results
agree. Every reached operand bound, update count, offset and projected
loop charge is checked. Universal claims and full wrapper budgets come
from Lean, not finite sampling.

```text
python scripts/check_schoof_quotient_work.py
python scripts/check_mathematical_proofs.py --refresh
```

A6c.2 subsequently closes polynomial Euclid and extended coefficients; see
[its complete map](SCHOOF_EUCLID_WORK.md). A6c.3 subsequently closes cached
Newton and full fast-reducer/verification/dispatch work; see
[the final composition map](SCHOOF_FAST_REDUCTION_WORK.md). Three ordered
pure-mathematics cost rounds remain: modular
powers/Frobenius/division-polynomial preparation (A6d.1), full controller
composition (A6d.2), and selected-prime/degree bounds (A6e). See the
[precise exit gates](SCHOOF_COEFFICIENT_WORK.md). This component does not
close the full Schoof/SEA coefficient-bit complexity theorem.
