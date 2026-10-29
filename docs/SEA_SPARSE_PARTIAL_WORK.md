# Stateful quotient and tangent partials

The mathematics boundary **A6d.2e.3b.2b** is closed in **67 endpoints**
across nine modules. All new source/audit/query checks pass at **2048 MiB**.
The combined freshness and axiom audit retains all preceding names and
passes **7,598 exact endpoints**, standard axioms only, **3,029 local
source/audit modules**, **3,036 main pins** and **76 current focused receipts**.
See [the proof receipt](benchmarks/sea-sparse-partial-proofs.json).

This boundary covers the complete generic sparse evaluator over the
actual quotient operations and the regular route's scalar tangent pairs.
It retains original nested indices, both unreduced falling-coefficient
loops, actual power/product/embedding order, immediate accumulation,
host-specific loop guards and every reciprocal-cache update. No division
occurs in a partial; the complete evaluator is proved to return.

| Module | Endpoints |
| --- | ---: |
| [Stateful composition](../lean/SEAStateResult.lean) | 11 |
| [Source-order monomials](../lean/SEASparsePartialCore.lean) | 5 |
| [Whole sparse streams](../lean/SEASparsePartialWork.lean) | 6 |
| [Formal derivative semantics](../lean/SEASparsePartialSemantics.lean) | 5 |
| [Quotient instance](../lean/SEAQuotientPartialInstance.lean) | 8 |
| [Whole quotient partial](../lean/SEAQuotientPartialWork.lean) | 7 |
| [Tangent instance](../lean/SEATangentPartialInstance.lean) | 14 |
| [Whole tangent partial](../lean/SEATangentPartialWork.lean) | 8 |
| [Generator-input bridge](../lean/SEASparsePartialInputs.lean) | 3 |

The algebraic result is the iterated mixed formal derivative over any
commutative ring. The quotient instance is interpreted inside its entire
quotient ring, preserving nilpotents. The tangent instance uses dual
numbers in the original field. No irreducibility, squarefree or
characteristic-zero premise is introduced.

The original matrix dimensions and coefficient height give a cap
`coefficientBits + dx * rows.size + dy * columns.size` for the unreduced
scaled coefficient and `max rows.size columns.size` for exponent sizes.
The eta-generator bridge derives matrix bounds from its original accepted
inputs. An observed output height or successful partial transcript is not
a premise. Empty/ragged rows retain their actual indices; excessive
derivative orders still pay their host's terminal guards.

Quotient inputs are canonical reduced arrays over a prime field, with a
positive-degree monic modulus. The constructor derives the reciprocal seed;
every selected operation preserves both its meaning and original degree
bound. Exact array agreement follows from equality in the whole quotient,
including nilpotents. Scalar tangent cost bounds hold at positive moduli;
their dual-number interpretation and exact host agreement use prime fields.
The value component also equals the ordinary scalar partial. All these
partial evaluators are total on their stated domains.

The native matrix passes **307 scenarios and 5,983 ordered arithmetic calls
per host**, with 946 selected monomials and 1,118 unreduced falling products.
Actual Python/CSharp delegates agree with the compositional model, and
Python's reciprocal is checked after every outer call. Repeated formal
differentiation followed by Horner evaluation supplies an independent ring
reference. Cases include characteristics 2/3/5/101/257, empty/ragged/zero
matrices, coefficient residues zero in the field, excessive orders,
degree-63/64 convolution and degree-95/96/97 reduction boundaries,
nilpotents, zero coordinates and nonzero tangent directions.

Prices are arithmetic/control units. The native checker uses exact
quotient component models and conservative proved tangent-body allowances,
with the source-pinned component receipts supplying inner schedule evidence.
It checks outer call order and values; it does not claim native timings or
new inner-call instrumentation. Constructor cost is composed separately in
the quotient's `from_input_closed` theorem.

Registered builds, combined freshness/axiom checks, all 12 audit-configuration
tests and owned lint/format checks pass. The native matrix is byte-stable
on replay and is integrated into the full checker. Complete target
construction **3b.2c** follows this boundary. Parent target, Elkies and SEA cost gates
remain open.
