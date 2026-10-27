# Schoof coefficient bit-work obligations

Checkpoint: 2026-10-26. **A6a closes 52 endpoints in four modules** for
signed schoolbook convolution and its final normalization. Every new
module directly compiles without diagnostics at `-M 2048`. The
[focused proof receipt](benchmarks/schoof-schoolbook-work-proofs.json)
records the combined current-source axiom audit.
A6b now closes another **78 endpoints in ten modules** for the complete
fixed-array Karatsuba source and its normalized arithmetic cost. The
universal bound includes unbalanced schoolbook leaves; equal input lengths
have a separate sharper three-branch bound. All new modules use 2 GiB.
See [the full A6b source/cost map](SCHOOF_KARATSUBA_WORK.md).
A6c.1 closes **73 endpoints in seven modules** for canonical schoolbook
quotient reduction and nonmonic division, exact rows/offsets/trim counts,
every pre-modulo operand and complete per-call arithmetic budgets. See
[the full quotient map](SCHOOF_QUOTIENT_WORK.md).
A6c.2 closes **70 endpoints in eight modules** for generated polynomial
Euclid, its sharp coefficient potential, exact unit/nonunit behavior,
both final literal inverse checks and complete gcd/inverse budgets.
See [the full Euclid map](SCHOOF_EUCLID_WORK.md).
A6c.3 is closed in **126 endpoints across eleven modules**: the 84-endpoint
cache engine and the 42-endpoint complete fast-reducer/verification/dispatch
composition. See [the final composition map](SCHOOF_FAST_REDUCTION_WORK.md).
A6d.1a adds **56 endpoints in four modules** for arbitrary signed cached
polynomial powers, exact source arrays/counts/cache state and complete
arithmetic work including exponent operations and the final unused square.
A6d.1b.1-2 close another **96 endpoints** for general nonmonic reference
powers, exact modular sums, lazy cubic state, pair powers and both valid
ordinate signs, including complete arithmetic costs; see
[the reference/pair map](SCHOOF_REFERENCE_PAIR_POWER_WORK.md). The parent
A6d.1 preparation is now closed by [complete weighted memo arithmetic](SCHOOF_WEIGHTED_DIVISION_WORK.md);
see [the subgate map](SCHOOF_CACHED_POWER_WORK.md). A6d.1b.3a adds **47
endpoints** for the actual Frobenius/projection call, complete work and
both image semantics; see [the exact map](SCHOOF_FROBENIUS_WORK.md).
A6d.1b.3b adds **58 endpoints** deriving nonmonic construction, eager/lazy
prepared invariants, exact root acceptance and complete signed entry
semantics/costs from the original modulus. This closes A6d.1b; see
[the complete construction map](SCHOOF_CONSTRUCTION_WORK.md).
**Two parent cost gates remain, with [five remaining executable substeps](SCHOOF_COUNTER_COST_GAPS.md).**
The complete gate passes **5,896 exact endpoints** over **2,281 local
modules**, with **2,288 main source pins** current and standard axioms only.

The initial 3,180-endpoint symbolic union hit Lean's 2 GiB allocation
limit during interpreter setup. The initial 52 cost endpoints moved into
a separate 2 GiB family, preserving the exact endpoint set. That family
now has 1564 endpoints after A6d.2c.3c.1–2; its cap remains 2 GiB.
[The measured failure](benchmarks/schoof-work-audit-memory.json) and five
passing configuration regressions record the reason and coverage checks.
No source or query cap was raised for this component.

This addresses the cost limitation explicitly retained in the
[research audit](RESEARCH_PAPERS.md): finite torsion-test or coefficient-
operation counts do not, by themselves, bound coefficient bit work.
The completed correctness proofs of Schoof and guarded SEA remain valid.
Full counter bit-complexity composition is a separate mathematical gate.

## Signed coefficients and every source prefix

For an integer coefficient list `v`, define

```text
mass(v) = sum(abs(coefficient) for coefficient in v).
```

Every coefficient has absolute value at most `mass(v)`. Before reducing
modulo the field, the actual schoolbook convolution has mass at most
`mass(left) * mass(right)`. The same envelope covers every completed-row
prefix and every partially completed row of its initially zero array.
Negative inputs and cancellation are included. These are results about
the computed loops, without a supplied successful trace.

The useful Karatsuba building block is also proved: adding the low and
high halves has mass at most the original array's mass. Addition,
subtraction, multiplication, zero padding, shifts and individual array
updates have proved envelopes. A6b subsequently certifies every reached
Karatsuba intermediate and the complete source work recurrence in
[its separate proof map](SCHOOF_KARATSUBA_WORK.md).

| Module | Endpoints | Exact result |
| --- | ---: | --- |
| [IntegerCoefficientMass](../lean/IntegerCoefficientMass.lean) | 18 | Signed l1 mass; coefficient/index bounds; append/split/take/drop; padded sums, differences, scalar products, convolution, shifts and binary-size consequences. |
| [SchoofSchoolbookBounds](../lean/SchoofSchoolbookBounds.lean) | 12 | The existing integer array update, full row, zero-skipping rows, completed-row prefixes and partial rows have the proved mass envelopes. The exact raw convolution has the source length and normalizes to the existing verified manual multiplication. |
| [SchoofSchoolbookWork](../lean/SchoofSchoolbookWork.lean) | 13 | Actual state-dependent multiply/add charges, both hosts' exact update counts, zero-row cost, complete loop cost and final normalization cost. |
| [SchoofCoefficientBitBudget](../lean/SchoofCoefficientBitBudget.lean) | 9 | Constant-free coefficient bit envelopes, every partial-row coefficient, monotone cost budgets, complete normalized reference-route bound and canonical field-input specialization. |

The source loops are Python's
[`_schoolbook_convolution`](../Python/Set8/division_polynomials.py)
and C#'s `PolynomialField.SchoolbookConvolution` in
[Schoof.cs](../CSharp/Set8/Schoof.cs). C# executes `n*m` multiply/add
updates. Python skips zero left coefficients and executes
`nonzero(left)*m` updates. Empty-input returns are included. The previously
proved zero-row identity justifies using the same reached coefficient
states for both cost models.

## Explicit cost model and bound

One integer addition, multiplication or remainder receives the conservative
elementary charge

```text
(bitlength(abs(left)) + bitlength(abs(right)) + 1)^2.
```

Each convolution update charges its actual multiplication, addition and
five administration units. Row/control checks and final coefficient
remainders/trimming are charged separately. The model concerns the
arithmetic core; it is not a verified model of native allocation, garbage
collection, iterator internals, compiler output or wall time.

Let `n,m` be the input lengths, `bL,bR` bounds on absolute input coefficient
bit lengths, and `bP=bitlength(p)`. Put

```text
B = bitlength(n) + bitlength(m) + bL + bR + 1
U = 2*(2*B + 1)^2 + 5
T = n*(m*U + 4) + (n+m)*((B+bP+1)^2 + 2) + 2.
```

Lean proves the normalized schoolbook arithmetic cost is at most `T`
for either host's row policy. This includes arbitrary signed input arrays.
Every raw output and partial-row coefficient has bit length at most `B`.
For canonical field coefficients, `bL=bR=bP` suffices. Actual field
execution uses a positive prime modulus; the cost function alone is a
total mathematical expression for every natural `p`.

No multiplication or reduction implementation is switched to establish
this bound. The efficient Karatsuba and cached-Newton paths stay in place;
this first theorem certifies their existing manual reference component.

## Independent source instrumentation

[The checker](../scripts/check_schoof_schoolbook_work.py) passes
**1,920 signed input pairs**, including exhaustive arrays of length 0–3
over `{-1,0,1}`, zero rows, unbalanced lengths, widths around the 64-cell
cutoff and coefficients through 1,024 bits. It observes **493,828 Python**
and **658,404 C# multiply/add updates**.

Python executes its unchanged production function on instrumented integer
subclasses and compares with ordinary integers. C# executes an exact source
slice of its original method, then a copy whose single multiply/add
statement calls a checked instrumentation wrapper. Both outputs agree
with each other and an independent convolution. Every reached update
checks its l1 envelope; update counts and arithmetic charges agree with
the formal models. This supplements the universal proofs.

```text
python scripts/check_schoof_schoolbook_work.py
python scripts/check_mathematical_proofs.py --refresh
```

The subsequent [50-endpoint precheck component](SCHOOF_ODD_TORSION_CHECKS_WORK.md)
also closes reached failure-operand bounds and once-only global checks.
The [92-endpoint proper-factor component](SCHOOF_PROPER_SPLIT_WORK.md)
closes A6d.2c.2a. The [80-endpoint whole-norm component](SCHOOF_WHOLE_NORM_WORK.md)
also closes A6d.2c.2b and the full construction gate.
Generated retry composition (A6d.2c.3) remains.

## Remaining mathematical cost rounds

These are additional cost obligations, not reopened curve-counting
correctness or protocol tasks. Each needs an actual source-shaped cost
theorem, a standard-axiom audit and a source/proof map before closure.

| Round | Concrete exit gate |
| --- | --- |
| A6a | **Closed:** the signed schoolbook loops, every prefix, exact host update counts and full normalized reference arithmetic budget above. |
| A6b | **Closed:** 78 endpoints prove exact source arrays and write safety, every reachable signed intermediate/prefix, complete recursive and normalized arithmetic budgets, a universal quadratic bound including unbalanced leaves and a sharper equal-length three-branch bound. See [the full map](SCHOOF_KARATSUBA_WORK.md). |
| A6c.1 | **Closed:** 73 endpoints prove both preparation policies, every canonical multiply/subtract operand, exact row/update/offset/trim counts, the source quotient/remainder, and complete per-call reduction/division bit-work budgets including the manual scalar inverse. See [the full map](SCHOOF_QUOTIENT_WORK.md). |
| A6c.2 | **Closed:** 70 endpoints prove the generated Euclid trace and nonincreasing opposite-remainder length potential, complete canonical gcd/inverse source results, exact unit/nonunit terminal behavior, general nonmonic final checks and all arithmetic costs including discarded terminal updates. See [the full map](SCHOOF_EUCLID_WORK.md). |
| A6c.3 | **Closed:** 126 endpoints prove exact canonical native Newton policies, generated cache/session precision and complete engine work, hit/reset behavior, actual fast-reducer correctness without an assumed guard, every raw subtraction operand, complete fast-call/verifier work and actual degree-96 dispatch with equal canonical results and retained reciprocal cache state. See [the complete composition map](SCHOOF_FAST_REDUCTION_WORK.md). |
| A6d.1 | **Closed:** cached/reference/pair powers, Frobenius preparation and complete division-polynomial memo arithmetic now compose. The final 85 endpoints derive weighted evaluator/cache reports, every local operand, signed public guards, fresh/retained setup, computed inverses, eager free seeds/factor, final normalization and actual retained public sessions. Existing manual algorithms, Python/C# outputs and the classical polynomial meaning agree. See [the complete map](SCHOOF_WEIGHTED_DIVISION_WORK.md). |
| A6d.2 | **A6d.2a closed:** 79 endpoints compose pair primitives, generated norm inverses and retained zero/unit-query arithmetic; see [the proof map](SCHOOF_PAIR_PRIMITIVE_WORK.md). **A6d.2b is also closed:** complete constructed attempts compose the arithmetic blocks, point branches and scalar/candidate loops; see [the complete attempt map](SCHOOF_PREPARED_ATTEMPT_WORK.md). Three exits remain: factor/sign retry, classical counter/CRT and SEA controller/fallback. See [the exact gap map](SCHOOF_COUNTER_COST_GAPS.md). |
| A6e | Bound the actual auxiliary-prime search and selected degrees in the field bit size. State precisely which classical asymptotic follows; separate any heuristic SEA speed claim. |

The parent execution queue remains **58 rows: 28 closed, 4 superseded,
26 open**. This work neither implements a protocol nor supplies a new
cryptographic distribution hypothesis.
