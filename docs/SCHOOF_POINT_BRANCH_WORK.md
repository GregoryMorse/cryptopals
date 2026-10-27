# Complete point-branch mathematics and arithmetic work

**A6d.2b.2 closes 65 endpoints in eight source/audit pairs.** Every source
directly compiles with zero diagnostics on Lean 4.35.0-rc3 at **2048 MiB**.
Source checkpoints: aab6a4e1 and 1010f834. The combined current-source audit
passes **5,896 exact endpoints** across **2,281 local source/audit modules**,
with **2,288 main source pins** current and standard axioms only.

The expanded symbolic query hit its 2 GiB interpreter limit; see
[the measured failure and resolution](benchmarks/schoof-point-branch-audit-memory.json).
The exception adapter is now queried with the polynomial/point source group
that already imports it. Every endpoint and cap is retained. Five audit
configuration regressions cover the updated dependency partition.

The reports cover the full source double, add and equality methods,
including every reached guard, early return and split request. The full
scalar/candidate loops and trace composition are also
[closed in 33 endpoints](SCHOOF_POINT_LOOP_WORK.md). The complete prepared
projective attempt is also [closed in 38 endpoints](SCHOOF_PREPARED_ATTEMPT_WORK.md).

## Exact proof map

| Module | Endpoints | Mathematical result |
| --- | ---: | --- |
| [SchoofPointFieldLaws](../lean/SchoofPointFieldLaws.lean) | 9 | Derive every manual arithmetic/query field law at compatible modulus roots and either cubic ordinate sign. A true zero reply is exactly the literal zero array; a false reply excludes literal zero. Derive the actual reduced curve-coefficient meaning. |
| [SchoofPointExceptionValues](../lean/SchoofPointExceptionValues.lean) | 9 | Convert established value-program exceptions into exact coordinate-valued results. Preserve bind, zero-query results and ordinary erasure; every error carries a coordinate whose exact query failed. |
| [SchoofPointBranchRules](../lean/SchoofPointBranchRules.lean) | 14 | Refine returned predicates with the actual reference reply. Compose known results, query-selected branches and literal guards without assuming success. Derive canonical zero/one/infinity and every seeded coordinate register. Returned-value control work is charged explicitly. |
| [SchoofPointDoubleWork](../lean/SchoofPointDoubleWork.lean) | 5 | Complete both hosts' short-circuit double reports, Python's reached base-method literal guards and the entire arithmetic body. Derive those repeated guards' false replies from the preceding certified queries. Preserve full work/cache state and exact split coordinates. |
| [SchoofPointEqualityWork](../lean/SchoofPointEqualityWork.lean) | 4 | Execute both z queries before deciding infinity; stop at the actual x/y comparison branch. Derive complete work and exact source-value erasure, including a split in the second query after the first reported infinity. |
| [SchoofPointAdditionWork](../lean/SchoofPointAdditionWork.lean) | 6 | Complete C# addition, including the full eager front before its h query, equal/vertical branches, nested double, infinity returns and every split prefix. |
| [SchoofPointPythonAdditionWork](../lean/SchoofPointPythonAdditionWork.lean) | 8 | Complete Python wrapper/base addition with its separate h/r order, repeated base front and literal comparisons. Retain the source's dynamic-double branch in the report; prove it unreachable on the wrapper's nonzero-h path. |
| [SchoofPointHostWork](../lean/SchoofPointHostWork.lean) | 10 | Select the actual host addition policy. Every successful double/add/equality report refines its projective field operation using the derived laws; every failed report identifies its exact failed query. |

[The proof receipt](benchmarks/schoof-point-branch-work-proofs.json)
records all endpoint names, current source hashes and standard-axiom output.
[The native receipt](benchmarks/schoof-point-branch-work-checks.json)
pins the full source methods, arithmetic/control models and observed results.

## What is derived

The canonical, bounded coordinates supplied to a point call are the function
contract. Each returned coordinate and each reached intermediate is derived
from the [generated arithmetic schedules](SCHOOF_POINT_SCHEDULE_WORK.md).
The report preserves the actual reciprocal cache, lazy cubic and unique
bounded certified unit entries.

A call need not succeed. The zero/unit query can reject at any reached
coordinate. That report retains every earlier arithmetic operation, prior
unit insertion, cubic fill and reciprocal-cache update. The exact rejected
coordinate is returned as the split request. No supplied successful inverse,
successful point attempt or list of intermediate values is a proof premise.

The manual arithmetic interface is also instantiated completely. Reduction
at a modulus root proves the arithmetic identities; the actual norm and
checked-unit facts prove the partial zero test. These imply the established
field-operation meanings for all successful reports and both ordinate signs.
The later preparation consumer must derive the actual starting point and
runtime contracts; it is not silently discharged here.

## Complete reached-work envelopes

Let D be the double arithmetic schedule budget, C the C# addition-front
budget, T the distinct-tail schedule budget, H/R the Python wrapper h/r
schedule budgets, X/Y the equality schedule budgets, and L the proved
structural zero-comparison budget. Every full scalar still expands to all
five pair products and both polynomial sums.

The report arithmetic envelopes are

~~~text
DoubleBody = D + 18
Double = DoubleBody + 2*L + 8

Equality = X + Y + 5

Tail = T + 18
CSharpAdd = C + max(Tail, Double+1) + 4

PythonBase = C + Tail + 3*L + 10
PythonR = R + Double + 2
PythonAdd = H + max(PythonBase, PythonR) + 4.
~~~

Point returns carry an explicit 16-unit control envelope; Boolean returns
carry four. Arithmetic/register and reached-bind allowances are included.
The comparison additions in Double cover Python's repeated literal z/y
guards. C# executes the arithmetic body directly after its certified queries;
the common double envelope bounds that route too.

For an entering cache of E units, a report with q permitted queries has

~~~text
actualCost + finalCubicPotential
    <= arithmeticEnvelope + q*QueryBudget(E+q) + enteringCubicPotential.
~~~

Use q=2 for double, q=4 for equality, and q=6 for either addition policy.
The later query budget derives the possible unit-cache growth; it does not
assume a fixed cache size throughout the call. Unreached branches contribute
no actual work. Maxima give uniform arithmetic bounds for the possible
branches, rather than adding all alternatives as if each executed.

C# computes r before querying h; a split at h therefore retains that work.
Python first queries its wrapper h. On a false reply it executes the base
method's literal z tests, recomputes the front and tests h literally.
Exact array erasure proves that repeated h is the already certified nonzero
value. Its dynamic-double branch is present in the definition but excluded
by that theorem. Reaching the ordinary distinct path costs **20 pair
products and 7 subtractions in Python**, versus **16 and 6 in C#**,
in addition to the full scalar and query internals.

Equality executes both initial z queries even when the first reports
infinity. Its y arithmetic and final query are reached only after a passing
x comparison. All these failures and short-circuits are represented.

## Native mathematical validation

~~~text
python scripts/check_schoof_point_branch_work.py
python scripts/check_mathematical_proofs.py --refresh
python -m pytest tests/test_mathematical_configuration.py -q
~~~

Eight retained sessions execute **464 full calls per language**:

| Operation | Calls |
| --- | ---: |
| Double | 96 |
| Add | 192 |
| Equality | 176 |

Each backend returns 190 points, 120 Boolean results and **154 split
requests**. Every output and exact split coordinate agrees between the
original methods, instrumented methods and independent manual execution.
All pair/polynomial operand, result and cache traces agree too. The Python
observer also checks every reached base-method literal comparison.

Fixtures include infinity, zero y, equal and vertical addition, distinct
points, all query-failure positions, false x/y comparisons and repeated
retained-cache calls. They include **14 equality splits in the second z
query after the first point reported infinity**, plus **14 rejections in
the nested double’s sixth query during equal-point addition**. Both backends exercise
Newton precision through **96 coefficients** using dense points, alongside
Karatsuba multiplication and degrees 95/96/97 around the reduction switch.
The fields include characteristics 2/3 and a 127-bit prime; signed raw
constructor coefficients require up to 133 bits.

The observed Python base front is recomputed 16 times. Neither its
unreachable h-zero path nor its double literal-zero return is reached,
matching the universal proof. Fresh nonunit rejections remain uncached;
successful units and the arithmetic caches persist across calls.

The cost route uses the proved manual linear unit cache; efficient native
hash tables are checked against its results and membership behavior.
Compiler/ABI/allocator/hash-table internals and wall time are outside this
elementary arithmetic model. Production Python/C# methods remain unchanged.

The subsequent [50-endpoint precheck component](SCHOOF_ODD_TORSION_CHECKS_WORK.md)
also closes reached failure-operand bounds and once-only global checks.
The [92-endpoint proper-factor component](SCHOOF_PROPER_SPLIT_WORK.md)
closes A6d.2c.2a. The [80-endpoint whole-norm component](SCHOOF_WHOLE_NORM_WORK.md)
also closes A6d.2c.2b and the full construction gate.
Generated retry composition (A6d.2c.3) remains.

## Next ordered mathematical exit

**A6d.2b.3 is closed in [33 endpoints](SCHOOF_POINT_LOOP_WORK.md).**
Complete scalar/candidate control, manual match work and unique/ambiguous
selection compose with these point reports.

**A6d.2b.4 is closed in [38 endpoints](SCHOOF_PREPARED_ATTEMPT_WORK.md).**
The next exit is A6d.2c: compose full factor/sign retries and all abandoned
parent work. Five counter/parameter exits remain.
This checkpoint makes no protocol or cryptographic-distribution claim.
