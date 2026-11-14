# R10.1 arithmetic primitives: partial component

Checkpoint: 2026-11-14. Eight source modules contain **88 theorem endpoints**
for the implemented arithmetic-price model. Every module compiles without
diagnostics. The component's fresh literal-name standard-axiom query and
source/dependency pins are recorded in the
[component receipt](benchmarks/curve-arithmetic-primitives-source-checkpoint.json).
**This is partial R10.1 progress. R10.1, A6e.2 and the whole goal remain open.**

The [detailed execution plan](PURE_MATH_ROUNDS.md) defines the remaining
rounds and R10.1's six implementation batches. This component supplies
batch A; it does not prove complete primitive coverage or either final
Schoof/SEA asymptotic. Published combined baseline remains 8,691 until R11.

## Model and proved conversions

`CurveArithmeticPowerModel.Bounded cost size C D` means
`cost <= C*(size+1)^D`. The shifted base covers size zero. Coefficients and
degrees in the conversions are closed constants, independent of inputs.
The model has comparison/monotonicity, addition, product, fixed power,
subtraction/division, bit size, conditional, list-sum and loop laws.
It converts to an unshifted bound at the explicit threshold `size >= 1`
and to real-valued `IsBigO` with a formal eventual witness.

`CurveArithmeticSubstitutionModel.rebase` handles generated dimensions:
if cost is bounded by `a*(radius+1)^d` and radius by `b*(size+1)^e`, then
cost is bounded by `a*(b+1)^d*(size+1)^(e*d)`. This makes coefficient-height
growth explicit rather than silently treating generated values as input bits.

In the following table, `X=size+1`. Each theorem states its own operand-bit,
length/count and field-size premises; the single envelope does not assert
that an arbitrary field value is bounded by its bit length.

| Source module | Endpoints | Representative proved bounds |
| --- | ---: | --- |
| `CurveArithmeticPowerModel` | 17 | Uniform majorants, composition, explicit unshifted threshold and `IsBigO`. |
| `CurveArithmeticScalarModel` | 11 | Normalization `53X^2`; Euclid `73X^3`; inverse wrappers `108X^3`; signed field inverse `209X^3`; field operation `120X^2`. Actual normalization/inverse reports are included. |
| `CurveArithmeticPolynomialModel` | 17 | Normalization `12X^3`; signed multiplication `30000X^4`; division `200X^4`; gcd loop `203X^5`. Actual signed products and normalization are connected to these budgets. |
| `CurveArithmeticPowerPrimitives` | 6 | Scalar power `125X^3`; reduced polynomial product `34000X^4`; reduced polynomial power `69000X^5`. Here the exponent parameter is its bit length. |
| `CurveArithmeticSubstitutionModel` | 4 | Generated-radius substitution, maxima and composed `IsBigO`. |
| `CurveArithmeticSeriesModel` | 10 | Series product `520X^4`; inverse `4096X^6`; power `2500000X^9`. The series coefficient-height bound uses the full numeric exponent; loop depth still uses its bit length. |
| `CurveArithmeticGroupModel` | 14 | Validated/normalized affine arithmetic: group addition `131072X^3`, negation `128X^2`, scalar multiplication `262144X^4`. Both validation and normalization remain charged. |
| `CurveArithmeticReducerModel` | 9 | Prepared reverse-Newton reduction: preparation `12X^3`, short branch `13X^3`, Newton step `65536X^4`, long branch `131072X^5`, complete budget `262144X^5`. Cold extension and both branches are covered. |
| **Total** | **88** | **Partial primitive component, not a full cost-model acceptance.** |

These are conservative upper bounds for the existing manual integer and
list-cell source schedules. They do not claim an optimized FFT exponent,
verify a language runtime or equate a unit fee with one CPU instruction.
Whole-entry price substitution and size profiles remain R10.1-R10.3.

## Exact frontier for the next batches

The definition-only `CurveArithmeticPriceInventory` module traverses
compiled definition bodies reachable from all four public R9 prices:
general/canonical classical and general/canonical SEA. It executes no
challenge and declares no dummy theorem. The generated
[price inventory](../outputs/research/mathematics/arithmetic-price-inventory.json)
contains 991 definitions, including 698 with cost-related names.

The [candidate frontier](../outputs/research/mathematics/arithmetic-primitive-frontier.json)
retains every exact candidate identifier and assigns planning batches B-D.
After lexical stops at model targets, 143 leaf-cost candidates remain.
The lexical/name classification is **not a mathematical coverage proof**.
Some candidates are accessors, generic arithmetic dictionaries, or aliases
already covered by theorems; classification must establish their actual
producer/consumer relationship. The final semantic frontier may be smaller.

Next, complete B-C's elementary controls, D's context/raw-power/concrete
dictionary producer laws, E's original-input profile and complete primitive
mapping, then F's full model audit. Never assume a returned report cost or
arbitrary fee dictionary is small. Preserve raw signed coefficient height,
verification, matching, raw matching-input width, admission rounds and
sampler cap before canonical/default specialization.

## Evidence and reproducibility

```text
python -X utf8 outputs/research/mathematics/checkpoint_arithmetic_primitives.py verify
```

The receipt distinguishes final source checks, exact-source lower-cap
memory failures, failed/superseded development checks, the definition-only
inventory and the fresh 88-name axiom query. Prerequisite source checks
are reused from the R9 component by exact hash, rather than rebuilt here.
R11 still owns the fresh combined mathematical source build.

All 88 names pass in the fresh 2048 MiB query in 108.658 seconds. Final
source checks cover 72 endpoints at 2048 MiB and 16 at 3072 MiB, with the
exact-source 2048 MiB failures retained. The definition-only inventory
passes at 3072 MiB after its own retained 2048 MiB failure; it contributes
zero theorem endpoints. Final source timings and development/retry evidence
remain separate in the receipt; active development time was not measured.

No native code changed or executed. The six delegated files are hash-checked
and excluded from the compiled dependency closure and commits. Physical
allocation, runtime/ABI behavior, oracle/protocol interpretation and
unproved distribution laws remain outside this pure-mathematics component.
