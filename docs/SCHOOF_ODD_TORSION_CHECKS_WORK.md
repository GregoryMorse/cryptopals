# Reached split operands and one-time odd-torsion checks

**A6d.2c.1 closes 50 endpoints in four source/audit pairs.** All four
sources compile without diagnostics on Lean 4.35.0-rc3 at **2048 MiB**.
Source checkpoint: `16d1c4a7`.

The combined current-source audit passes **5,538 exact endpoints** across
**2,181 local source/audit modules**, with **2,188 main source pins** current
and standard axioms only. All **52 focused receipts** are current.

The actual failed coordinate now has derived canonicality, degree and
coefficient-height bounds. The initial component's derivative and cubic
inverse checks have complete costs and rejection paths. Their reached
arithmetic state feeds the first trace attempt without repeating its
constructor. Child retries still omit these once-only checks.

Actual factor/sign construction and the complete retry tree remain open.
Five wider mathematical cost exits remain in
[the ordered queue](SCHOOF_COUNTER_COST_GAPS.md).

## Exact proof map

| Module | Endpoints | Proved result |
| --- | ---: | --- |
| [SchoofReducedTraceOperands](../lean/SchoofReducedTraceOperands.lean) | 19 | Manual reduction, sums, products, negation, powers, projections, initial points and Frobenius images preserve canonical arrays below the modulus degree. Instantiate the complete reached-coordinate induction, including exceptions. The actual failed attempt payload has derived coefficient bounds and a genuinely nonunit query. |
| [SchoofDerivativeWork](../lean/SchoofDerivativeWork.lean) | 11 | Compute the source index/coefficient products, normalize and trim the generated derivative. Prove exact equality with the established polynomial derivative, raw product bit bounds, output degree and complete preparation cost for arbitrary signed input arrays. |
| [SchoofOddTorsionChecksWork](../lean/SchoofOddTorsionChecksWork.lean) | 11 | Execute the derivative inverse before the cubic read/inverse. Preserve all units and valid arithmetic state, including both rejection stages. Derive acceptance from squarefreeness and cubic coprimality, using the actual inverse algorithm and remainder transport. Charge lazy cubic filling once through the existing potential. |
| [SchoofVerifiedInitialAttemptWork](../lean/SchoofVerifiedInitialAttemptWork.lean) | 9 | Compose initialization, global checks and the first trace on the actual reached state. Prove complete work, exact result erasure, runtime/query bounds, actual failed-coordinate contracts and equality with the established attempt result under the geometric input laws. |

[The proof receipt](benchmarks/schoof-odd-torsion-checks-work-proofs.json)
records exact theorem names and axiom dependencies.
[The native receipt](benchmarks/schoof-odd-torsion-checks-work-checks.json)
pins the source and execution evidence.

## Reached operands

For a component modulus of degree d, each coordinate array is normalized
and has length at most d. Its coefficients lie in the prime field, so the
field bit bound also bounds every coefficient. These properties propagate
through every reached arithmetic operation and zero query, including the
coordinate whose query aborts the attempt.

No error-payload validity certificate is supplied. The established complete
trace induction derives it from the manual operation laws and generated
initial point/Frobenius arrays. The exact error survives setup, selection
and the new global-check composition. It is nonzero, and the gcd of its
recomputed norm with the modulus is not one.

These are the inputs needed for the next computed split and child bounds.
They do not assume that the split algorithm has already succeeded.

## Derivative and precheck work

Both hosts first compute the products i*c[i], discard the constant term,
then normalize and trim. The polynomial derivative meaning is inherited
from the existing exact integer derivative bridge. Raw products can be
larger than field elements; their bit lengths are bounded before reduction.

Let h bound the field/coefficient bits, d be the modulus degree, and I(h,d)
be the already-proved complete checked polynomial-inverse budget. Put

~~~text
D(h,d) = d*((size(d)+h+1)^2 + (size(d)+2*h+1)^2 + 7) + 10
G(h,d) = D(h,d) + 2*I(h,d) + 18.
~~~

D covers index products, field normalization, trimming and traversal/control
work. G covers both actual inverse attempts and the cubic property read.
For every valid starting runtime,

~~~text
checkCost + finalPotential <= G(h,d) + initialPotential.
~~~

The derivative rejection returns the original arithmetic state and never
reads the cubic. If the derivative check passes, C# may fill its lazy cubic
and extend the reciprocal cache. A subsequent cubic rejection retains that
state and work. Python reads its eagerly generated cubic. Neither check
adds entries to the point-query unit cache.

Let A be the initialization budget including its derived initial potential,
and B the established point-read/Frobenius/trace continuation budget. The
fresh verified initial attempt has budget

~~~text
VerifiedInitialBudget = A + G(h,d) + B + 14.
~~~

With q the existing reached-query envelope and an initially empty unit
cache, its cost plus final potential is at most
VerifiedInitialBudget + q*QueryBudget(q). Initialization and both precheck
rejections retain their actual prefixes. The normalized Context is derived
by the earlier raw-modulus construction proof; normalization belongs before
this once-only initialized execution.

## Correctness domain

Work and erasure cover valid bounded component construction, including
invalid optional roots, squarefree rejection, cubic rejection, invalid
signed fields and later point/scan failures. The source trace still
requires positive ell within its native integer representation.

For geometric acceptance, the modulus is squarefree and coprime to the
curve cubic. A valid signed component also satisfies its polynomial root
law. These mathematical input laws imply that initialization and both
computed inverse checks accept. They are not assumptions about a returned
inverse or a successful program execution.

Under those laws, the new reference result equals the established complete
attempt's result, wrapped with its explicit result tag. The earlier
torsion/Frobenius-domain theorem therefore still supplies exact trace or
exact split. General factor/sign retries and whole-counter bit complexity
remain separate obligations.

## Native correspondence

~~~text
python scripts/check_schoof_odd_torsion_checks_work.py
python scripts/check_mathematical_proofs.py --refresh
python -m pytest tests/test_mathematical_configuration.py -q -p no:cacheprovider
~~~

**118 full initial paths per language** compare original source, observed
source and independent manual reports. The checks execute after the actual
constructor and before the actual first trace; all state is retained.

Both languages exercise seven derivative rejections and seven cubic
rejections. Python additionally exercises twenty eager invalid-root
constructor rejections. The prechecks accept 84 Python and 104 C# paths,
preserving their existing root policies. C# fills its cubic 111 times;
Python fills none during these checks. The inverse reports traverse 460
Python and 526 C# rows, including rejection paths.

The subsequent traces reach six Python and seven C# splits. Every actual
payload is canonical, below its component degree and bounded in coefficient
bits. All constructor, derivative, inverse, getter, polynomial, pair, query
and match events and final states agree with the independent reports.
Both policies reach Newton precision 97. Seven configuration checks pass.

The combined symbolic axiom query previously exhausted its 2 GiB cap.
The [recorded failure](benchmarks/mathematics-symbolic-query-memory.json)
motivates smaller symbolic query groups, preserving every exact endpoint
and the same cap. Source/audit caps and the established Hasse exception
remain unchanged. Audit batching checkpoint: `314a84f3`.

These finite executions supplement universal proofs. Boundary fixtures can
lie outside the additional torsion geometry domain. The elementary work
model excludes native ABI, allocation/hash-table internals, diagnostic
string formatting and wall-clock performance.

## Next mathematical milestones

**A6d.2c.2:** execute the repeated norm, gcd, quotient/product/remainder
certificates and sign-root construction. Derive both actual child objects'
degree, height, root and cache contracts, respecting eager construction and
the different root-check positions in Python and C#.
Connect the computed norm to the split-selection model through its full
quotient-polynomial remainder identity, including reducible moduli. Derive
the vanishing `y` coefficient for every reached signed-component coordinate
and failure, as required to exclude the signed nilpotent rejection branch.

**A6d.2c.3:** compose every reached parent, constructed child and recursive
continuation with the conserved degree/sign weight. Retain the second
child's constructor work even if the first continuation stops. Prove the
complete retry cost before advancing to counter/controller composition.
