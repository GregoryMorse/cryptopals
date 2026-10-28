# Scalar inverse and value/tangent arithmetic

This is the pure-mathematics **A6d.2e.3b.1** component of the
[Elkies target-construction gate](SEA_ELKIES_COST_WORK.md). Its **73 named
theorems in seven modules** compile directly on Lean 4.35.0-rc3 at
**2048 MiB**, with zero diagnostics. The registered build and combined
audit pass **7,531 exact endpoints**,
retaining all preceding names with standard axioms only. There are
**3,011 local source/audit modules**, **3,018 main pins**
and **75 current focused receipts**. All 12 audit-configuration tests and
owned lint/format checks pass. Native replay is byte-stable. See the
[proof receipt](benchmarks/sea-field-tangent-proofs.json).
The whole target gate 3b and whole Elkies gate 3 remain open.

| Module | Endpoints | Mathematical contract |
| --- | ---: | --- |
| [SEAWorkResult](../lean/SEAWorkResult.lean) | 8 | Once-only sequential composition, cached results and retained failed work. |
| [SEAFieldInverseWork](../lean/SEAFieldInverseWork.lean) | 16 | Signed input reduction, original Euclidean states and unreduced temporaries, both rejection guards, complete cost, canonical return and exact manual-inverse meaning. |
| [SEAFieldDivisionWork](../lean/SEAFieldDivisionWork.lean) | 10 | Attempted inverse followed by unreduced multiplication and normalization; original-input cost includes rejected inverses. |
| [SEATangentWork](../lean/SEATangentWork.lean) | 11 | Every literal value/tangent operation body, including both quotient divisions, exponent-zero controls and all once-only sequences. |
| [SEATangentSemantics](../lean/SEATangentSemantics.lean) | 10 | Source bodies interpret the established formal field-derivative calculus, in every characteristic and for every nonnegative exponent. |
| [SEAFieldTangentWork](../lean/SEAFieldTangentWork.lean) | 12 | Actual signed scalar operations instantiate every generic body price, canonical-domain contract and field interpretation. |
| [SEAFieldTangentDomain](../lean/SEAFieldTangentDomain.lean) | 6 | The tangent quotient has exactly the original value-divisor unit domain, even for composite moduli; direct quotient/power derivative identities over prime fields. |

The modulus is a natural number. Scalar inversion and division reject
moduli at most one. Bounds for their attempted work need no primality or
successful-return premise. The Euclidean invariant bounds every reached
remainder, signed coefficient, quotient and unreduced coefficient product
by the original modulus; source work is charged before reduction. The
modulus guard, initial signed normalization, terminal coprimality check
and final conditional signed normalization are all included. The inverse
has a derived cubic allowance in the modulus bit size, plus the initial
normalization price for the original signed input.

Other scalar bodies and their tangent interpretation use a positive
modulus and nonnegative exponents. Cost/canonical-domain contracts also
hold for composite moduli; the field derivative interpretation states its
prime-field premise explicitly. The generic tangent contracts allow a
failed base operation and retain its work. They can later be instantiated
by quotient-polynomial arithmetic without assuming every divisor is a unit.

## Literal operation schedules

| Tangent operation | Actual base calls |
| --- | --- |
| Constant | Two constants: the supplied value and zero tangent. |
| Add/subtract | Two corresponding base operations. |
| Negate | Two base negations. |
| Multiply | Three base multiplications followed by one addition. |
| Divide | Divide the values; multiply that cached quotient by the denominator tangent; subtract from the numerator tangent; divide by the original denominator value again. |
| Power, exponent zero | The actual manual value power is still called, followed by a zero tangent constant. |
| Power, positive exponent n | Value power n, constant n, value power n-1, then two multiplications. |

The quotient performs and pays two manual inverse attempts. It introduces
no inverse of a tangent or of an already computed quotient. Its tangent is
`(a' - (a / b) * b') / b`, equal to `(a' * b - a * b') / b^2` on its
unit domain. The power tangent is `n * a^(n-1) * a'`; the coefficient n
is cast into the actual characteristic, so no injectivity or
characteristic-zero assumption is hidden in the rule.

The sequential model charges one administration unit per attempted bind.
It evaluates each operation once and passes its cached value onward.
Failure immediately returns the work already paid; no later body runs.
All allowances are arithmetic/control units, not timings, hardware costs
or the final Elkies/SEA asymptotic.

## Cross-language evidence

The [native certificate](benchmarks/sea-field-tangent-checks.json) checks
**5,382 calls per host**, with exact source-pinned Python and CSharp
inverse, scalar-field and tangent bodies. All ordered base calls and
Euclidean states agree. An independent closed-form derivative reference
uses a modular inverse and the quotient-rule numerator instead of the
source's cached-quotient formula. Inputs include empty unit domains,
zero/nonunit divisors, composite moduli, signed 1000-bit values and both
zero and positive exponents. Source hashes are checked before and after
the run. The already published scalar-partial receipt supplies the manual
power's inner-round validation; these tangent checks use its proved
power allowance, rather than claiming a new exact power-work trace.

Per host: 372 rejected calls, 14,301 ordered base calls, 6,880 Euclidean
states and 1,560 inverse attempts. The work including conservative power
allowances is 70,408,093 units for Python and 71,267,177 for CSharp, below
the common original-input allowance 1,945,448,672.

## Exact remaining boundary

Next is **3b.2**: instantiate quotient-polynomial body prices, then
compose the actual classic regular/exceptional, generic scalar/whole-fiber
and regular value/tangent target programs. Include repeated partials,
all inverse failures, failed square-root searches, candidate signs,
original eta-input bounds and native caller/index preconditions.

The sparse partial's general-ring identity was closed in 3a. This
checkpoint closes the scalar inverse/division and tangent-operation
bodies; it does not close the whole sparse tangent/quotient partial
loop or any complete target-program cost. Later recurrence/kernel,
validation/signed-eigenvalue, whole-Elkies, Atkin, controller/fallback,
parameter and supported-asymptotic gates remain as documented in the
[mathematical queue](MATHEMATICAL_GAPS.md). No protocol or cryptographic
distribution result is asserted here.
