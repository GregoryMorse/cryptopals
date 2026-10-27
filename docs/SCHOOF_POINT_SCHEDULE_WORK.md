# Source-order projective arithmetic work

**A6d.2b.1 closes 61 endpoints in six source/audit pairs.** Each source
directly compiles with zero diagnostics on Lean 4.35.0-rc3 at **2048 MiB**.
The source checkpoint is da9e9289. The combined current-source audit passes
**5,838 exact endpoints** across **2,263 local source/audit modules**, with
**2,270 main source pins** current and standard axioms only.
These results cover the complete straight-line arithmetic blocks and their subsequent certified query.
Complete branching point operations are now closed in [65 endpoints](SCHOOF_POINT_BRANCH_WORK.md).
Scalar/candidate loops are also [closed in 33 endpoints](SCHOOF_POINT_LOOP_WORK.md).
The prepared attempt is also [closed in 38 endpoints](SCHOOF_PREPARED_ATTEMPT_WORK.md).

## Exact proof map

| Module | Endpoints | Mathematical result |
| --- | ---: | --- |
| [SchoofReachedWork](../lean/SchoofReachedWork.lean) | 9 | Sequential reports preserve reached state/work on exceptions. Compose cache-growth bounds, a state potential, exact result erasure and returned-value predicates. The query envelope accounts for all prior permitted insertions. |
| [SchoofPointRuntime](../lean/SchoofPointRuntime.lean) | 6 | Combine the actual reducer/cubic state with unique bounded certified unit entries. Prove cache-independent query erasure, query-budget monotonicity and the full query report, including rejection. Lift arithmetic leaves into this runtime and specialize composition/weaken rules. |
| [SchoofPointArithmetic](../lean/SchoofPointArithmetic.lean) | 7 | Derive exact manual add/negate/subtract/multiply/signed-scale values, canonical shapes, operand bounds, actual cache invariants and full work. Charge literal array-zero comparisons and the hosts' different curve-coefficient reads. |
| [SchoofPointRegisters](../lean/SchoofPointRegisters.lean) | 8 | Every instruction and finite schedule has exact manual erasure, derived canonical intermediate/register bounds, complete reached work and preserved runtime invariants. The theorem applies to every prefix as well as the complete list. |
| [SchoofPointSchedules](../lean/SchoofPointSchedules.lean) | 15 | Seven source-order schedules have literal operation counts. Their actual values equal the established double, cross-coordinate and distinct-addition formulas. Preserve Python wrapper operand order, shared z squares, C#'s eager r expression and the coefficient read before the inner square. |
| [SchoofPointScheduleBounds](../lean/SchoofPointScheduleBounds.lean) | 16 | Derive complete block budgets, exact point returns and canonical point coordinates. A following zero query preserves every reached arithmetic/query cost and actual state, including a query that requests a split. |

[The proof receipt](benchmarks/schoof-point-schedule-work-proofs.json)
records every exact endpoint, source pin and standard-axiom dependency.
[The native receipt](benchmarks/schoof-point-schedule-work-checks.json)
records the independent arithmetic checks and source-sliced harness hash.

## Source arithmetic that must remain in the proof route

Registers store immutable coordinate values. Each instruction executes the
existing generated arithmetic report, updates its actual reducer/cubic state,
and stores the computed result. A proof derives each next register's canonical
shape and coefficient/degree bounds from the preceding state. No list of
assumed intermediate values or successful inverse is supplied.

A scalar call still invokes all five pair products and both polynomial sums,
including zero-coordinate work. The curve-coefficient instruction has a
different host implementation: Python reads its prepared value; C# executes
its actual reduction of the original coefficient. Both have the same
derived manual value. C# reads this property **before** evaluating
the nested z-square multiplication, as its argument evaluation requires.

| Arithmetic block | Pair products | Pair additions | Pair subtractions | Full scalar calls | Coefficient reads |
| --- | ---: | ---: | ---: | ---: | ---: |
| Double formula | 10 | 1 | 3 | 5 | 1 |
| C# addition front | 8 | 0 | 2 | 0 | 0 |
| Distinct-addition tail | 8 | 0 | 4 | 1 | 0 |
| Python wrapper h | 4 | 0 | 1 | 0 | 0 |
| Python wrapper r, after its h arithmetic | 4 | 0 | 1 | 0 | 0 |
| Equality x test | 4 | 0 | 1 | 0 | 0 |
| Equality y test, reusing its z squares | 4 | 0 | 1 | 0 | 0 |

C# computes its entire addition front, including r, before its h query.
Python's wrapper first computes h; it computes r only on the zero-h branch.
On the other branch, its base method repeats the front arithmetic.
The schedules preserve these separate blocks; full branch composition must
place the intervening queries in their real positions.

## Complete block work

Let M, A and S be the proved pair multiplication, addition and subtraction
budgets, K(j) the full scalar budget for a j-bit signed input, and R the
polynomial-reduction budget. The double schedule's exact envelope is

    10*M + A + 3*S + 3*K(2) + K(3) + K(4) + R + 42.

The five scalars are 4, 3, 2, 8 and 2. Their bit lengths are 3, 2, 2, 4
and 2. The C# coefficient read contributes R+2; two explicit
register/control allowances per instruction contribute 40. Converting the
final registers into a point adds one further report-bind allowance.

The C# front has envelope 8*M+2*S+20. Its distinct tail has
8*M+4*S+K(2)+26. Each h/r or x/y block has 4*M+S+10.
The arithmetic report includes the lazy cubic potential on both sides;
a first fill is paid once, rather than once per multiplication.

For a schedule P, its following query has envelope

    budget(P) + 1 + Q(E+1),

where E is the entering unit count. The +1 is the report bind; Q is the
complete zero/unit-query envelope. The exact report theorem retains the
prefix cost, the query's actual reached cost and the query's resulting
state. An inverse rejection cannot discard the preceding arithmetic or
reset the cache.

More generally, sequential composition of reports with permitted query
counts q and r uses Q(E+q+r). The proof derives the later entry bound and
uses monotonicity to pay both parts. This covers a first operation that
splits as well as a later failure.

## Native arithmetic evidence

    python scripts/check_schoof_point_schedule_work.py
    python scripts/check_mathematical_proofs.py --refresh
    python -m pytest tests/test_mathematical_configuration.py -q

Eight retained sessions run **112 Python** and **80 C#** block calls.
Fields include characteristics 2 and 3 and a 127-bit prime; modulus degrees
are 1, 2, 3, 7, 95, 96 and 97. Signed constructor coefficients exceed the
field size. Repeated blocks retain their actual reducer and cubic state.

The checker reads the schedules directly from Lean source. Independent
manual convolution/reduction reports compute every register and work
charge. Their pair/polynomial operand, result and cache traces agree with
original and instrumented source arithmetic slices. C# coefficient-read
events verify its position before the nested product. Both native reduction
policies are exercised.

The slices are **arithmetic blocks delimited by guards and queries**.
Their omitted guards/queries are not certified as whole point calls by
this test. Separate [complete point-branch proofs](SCHOOF_POINT_BRANCH_WORK.md)
now cover those guards, queries and wrapper/base control. Scalar/scan loops
are also [closed](SCHOOF_POINT_LOOP_WORK.md), as is
[preparation composition](SCHOOF_PREPARED_ATTEMPT_WORK.md). The full Python/C#
methods remain unchanged.

The subsequent [50-endpoint precheck component](SCHOOF_ODD_TORSION_CHECKS_WORK.md)
also closes reached failure-operand bounds and once-only global checks.
The [92-endpoint proper-factor component](SCHOOF_PROPER_SPLIT_WORK.md)
closes A6d.2c.2a. The [80-endpoint whole-norm component](SCHOOF_WHOLE_NORM_WORK.md)
also closes A6d.2c.2b and the full construction gate.
Generated retry composition (A6d.2c.3) remains.

## Next mathematical obligations

1. **Closed A6d.2b.2:** [65 endpoints](SCHOOF_POINT_BRANCH_WORK.md) cover
   all double/add/equality branches, exact split coordinates, returned bounds,
   complete work and the field laws derived at compatible roots and either sign.
2. **Closed A6d.2b.3:** [33 endpoints](SCHOOF_POINT_LOOP_WORK.md) compose
   complete scalar/candidate loops, source-order list work, exact ordered
   matches, unique/ambiguous selection and their complete trace reports.
3. **Closed A6d.2b.4:** [38 endpoints](SCHOOF_PREPARED_ATTEMPT_WORK.md) derive
   actual constructed starting contracts and complete work for every reached
   constructor/getter/Frobenius/point/scan/selection prefix.
4. **Next A6d.2c:** compose complete factor/sign retries and every abandoned
   parent prefix, including actual child construction and invariant bounds.

Five counter/parameter exits remain open, beginning with A6d.2c.
This checkpoint is deterministic arithmetic and complexity.
