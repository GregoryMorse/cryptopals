# Two-torsion residue and curve-guard work

**A6d.2d.2 is complete in 48 mathematical endpoints.** The five new
families compose the actual two-torsion arithmetic, its parity result,
raw signed discriminant work and accepted/rejected post-primality guards.
The complete classical counter gate remains open at **A6d.2d.3**.

All new source/audit families use Lean 4.35.0-rc3 with a 2048 MiB cap.
The arithmetic model retains squared combined-operand-bit charges and
explicit control work. It does not assert native compiler, allocation,
fixed-width API or arbitrary-precision library implementation verification.

## The zero-difference case and native gcd order

Both hosts call gcd with the cubic first and the Frobenius difference
second. Earlier parity interpretation used the reverse order and a
nonzero-right-input premise. That premise cannot be carried into the
literal native order: the difference can be zero.

`SchoofGcdDegreeBridge.source_length_degree` proves the canonical gcd
length/degree equivalence without either input being nonzero. The proof
includes the both-zero case. `euclidean_gcd_degree_comm` uses mutual
divisibility, so it does not assume that two unnormalized Euclidean gcds
are literally equal. `source_long_comm` and `trace_mod_two_native_order`
then supply the exact native-order parity bridge.

For the nonsingular example `p=5, a=-1, b=0`, the cubic is `X^3-X` and
the computed power is `X`. The difference is empty and gcd returns the
cubic, yielding an even trace. The native matrix contains **93** such
zero-difference cases. The universal theorem covers them independently
of the numerical matrix.

## Generated arithmetic and derived representations

`SchoofTwoCubicWork` starts from the original signed `a,b`. It proves
that C#'s normalized `[b,a,0,1]` equals Python's literal
`[b % p,a % p,0,1]`, with width four, canonical coefficients and the
actual curve-cubic denotation. Its two different input-normalization
costs retain the original input-height parameter.

The generated standalone power starts at `[0,1]`, uses exponent `p` and
reduces modulo that cubic. Its output is canonical, has width at most
three and denotes `X^p % cubic`. The source loop's final unused square
is retained and charged. No successful power, inverse or polynomial
representation is supplied by a caller.

`SchoofTwoResidueWork` follows with ordinary normalized negation and
addition. It does **not** introduce a quotient reduction after subtracting
`X`. Its fixed polynomial is canonical with width at most three, including
the empty array. The actual cubic-first gcd is the computed plain Euclid
report, including its discarded divisions and terminal monic
normalization. Extended-coefficient work is not counted as native plain-gcd
execution. The gcd output has at most four cells; this follows from
divisibility of the nonzero cubic, not from a nonzero-difference premise.

The generated report retains the power, difference, gcd, parity value
and work. `exact_residue` proves that value is the actual curve trace
modulo two. `state_policies_agree` proves equal Python/C# arrays and
results, while allowing their actual work to differ.

Write `I` for original coefficient bit height and `h` for field bit
height. The complete two-torsion allowance is the sum of these existing
explicit budgets:

```text
inputBudget(I,h)
  + ReferencePowerWork.budget(h,3,3,h)
  + DivisionPrimitiveWork.differenceBudget(h,3)
  + 3*(PolynomialEuclidWork.divisionBudget(h,5)+2)
  + EuclidInverseWork.inverseBudget(h)
  + PolynomialArithmeticWork.multiplicationBudget(h,5)
  + 8 + 41.
```

The Euclid width parameter five is derived from the actual initial
four-cell cubic and at-most-three-cell difference. The final `41`
includes the proved bounded length-comparison charge and branch control.

## Guard arithmetic and its geometric meaning

The discriminant guard evaluates `4*a^3 + 27*b^2` on the original signed
coefficients. `discriminant_manual` connects the literal fixed powers to
the explicit repeated-product arithmetic route. Every raw operand and
temporary has bit height at most `3*I+6`; normalization is charged before
the zero test. The resulting bound is

```text
9*(2*(3*I+h+6)+1)^2 + 24.
```

The small-field comparison adds at most `(h+4)^2+3`. Its rejecting branch
does not execute discriminant or polynomial work. Fixed integer powers
are interpreted by their hand-expanded arithmetic here; this is not a
theorem about the internal implementation of `.NET BigInteger.Pow`.
The native checks compare its values with that manual route.

`curve_discriminant` proves the short-Weierstrass discriminant is
`-16*(4*a^3+27*b^2)`. For a prime field, the guard accepts exactly when
the field has at least five elements and the curve is elliptic.
Acceptance constructs its own ellipticity instance; the converse proves
that a valid curve is not spuriously rejected.

`SchoofCheckedTwoWork` composes the guard and generated polynomial report.
It charges both outcomes, returns no polynomial report after rejection,
and derives the actual trace residue after acceptance. Its complete work
bound is `guardBudget + twoTorsionBudget + 1`.

**Scope of field validation:** these statements take a mathematically
prime field as their domain. The actual source primality predicate and
auxiliary-prime search have separate prices to compose in A6d.2d.3 and
bound in A6e. This component does not discharge a probabilistic
primality-test soundness claim or hide that predicate's work inside a
constant. The native guard matrix tests the post-primality guard only;
its non-small field inputs are known primes.

## Exact proof inventory

Names below are in `Cryptopals.<module>`.

| Source | Endpoints | Theorems |
| --- | ---: | --- |
| [SchoofGcdDegreeBridge](../lean/SchoofGcdDegreeBridge.lean) | 4 | `source_length_degree`, `euclidean_gcd_degree_comm`, `source_long_comm`, `trace_mod_two_native_order` |
| [SchoofTwoCubicWork](../lean/SchoofTwoCubicWork.lean) | 15 | `literal_normalization`, `literal_length`, `low_length`, `literal_canonical`, `literal_normalized`, `literal_polynomial`, `x_normalized`, `x_polynomial`, `input_cost_bound`, `power_canonical`, `power_length`, `power_bounded`, `power_polynomial`, `power_policies_agree`, `power_cost_bound` |
| [SchoofTwoResidueWork](../lean/SchoofTwoResidueWork.lean) | 12 | `source_gcd_length_bound`, `fixed_canonical`, `fixed_length`, `fixed_polynomial`, `gcd_source`, `gcd_length`, `gcd_parity`, `gcd_cost_bound`, `difference_cost_bound`, `complete_cost`, `exact_residue`, `state_policies_agree` |
| [SchoofCurveGuardWork](../lean/SchoofCurveGuardWork.lean) | 10 | `discriminant_manual`, `raw_bounds`, `operation_bounds`, `discriminant_cost_bound`, `accepted_conditions`, `cost_bound`, `curve_discriminant`, `accepted_isElliptic`, `elliptic_accepted`, `acceptance_iff_elliptic` |
| [SchoofCheckedTwoWork](../lean/SchoofCheckedTwoWork.lean) | 7 | `rejected_exact`, `accepted_exact`, `none_iff_rejected`, `complete_cost`, `accepted_residue`, `accepted_correct_and_bounded`, `valid_curve_correct_and_bounded` |

## Native mathematical validation

[The isolated checker](../scripts/check_schoof_two_work.py) passes
**555 cases per host**. It executes the literal two-torsion branch and
post-primality scalar guard. Full standalone-power and plain-gcd traces
match the manual reports; both hosts' arrays and results agree.

The matrix includes **478 accepted curves**, **62 singular rejections**,
**15 small-field rejections**, original coefficients up to **257 bits**,
and **93 empty differences**. Accepted parity is also checked by direct
finite-field point enumeration using independently counted square
multiplicities. All local and composed work bounds hold. Numerical
agreement supplements the general Lean proofs and does not replace them
with an empirical claim.

The checker is included in `python scripts/check.py`. Unchanged full
replays preserve [its receipt](benchmarks/schoof-two-work-checks.json)
byte-for-byte.

The fresh [aggregate mathematical audit](benchmarks/mathematics-first-proofs.json) passes **5,987 exact endpoints** across **2,305 local source/audit modules**, with **2,312 main pins** current and standard axioms only. All **59 focused receipts** and **2,425 distinct focused pins** are current. Seven audit-configuration tests and lint/format checks pass. Every new family retains the 2048 MiB default; existing Hasse exceptions are unchanged. Native replay is byte-stable. Source checkpoint: `14b91fe5`.

## Remaining mathematics in order

1. **A6d.2d.3:** compose preparation and complete generated retries over
   the actual auxiliary list. The current Python and C# counter entries
   both construct fresh division-polynomial factories at every odd prime;
   charge each fresh constructor and memo computation. The retained C#
   session theorem applies to the separate reusable-factory API, not to
   these counter entries. Derive all interfaces, add this two-torsion/guard
   work, the completed CRT/root work, outer-loop/list/stop controls,
   field-validation/search prices and final order arithmetic. Include
   both C# non-elementary square-root calls and Python's distinct
   fixed-degree integer-root initializer/operations. Python's elementary
   route still computes its initial root. State source progress-callback
   invocation counts and exclude or separately price caller callback work.
2. **A6d.2e:** complete SEA controller and deterministic fallback costs.
3. **A6e.1:** actual search, prime-product and selected-degree parameters.
4. **A6e.2:** the supported end-to-end asymptotic, with any faster SEA
   expectation or prime-type heuristic stated separately.

These are mathematical composition and complexity obligations. No
protocol execution or cryptographic output-distribution claim is added.
