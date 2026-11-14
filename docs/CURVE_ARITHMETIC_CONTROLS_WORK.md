# R10.1 control costs and producer contracts

Source checkpoint: 2026-11-14. **161 endpoints in eight modules pass
zero-diagnostic source checks and a fresh literal-name standard-axiom query.**
The [receipt](benchmarks/curve-arithmetic-controls-source-checkpoint.json)
and [special-producer map](../outputs/research/mathematics/arithmetic-special-producer-map.json)
retain exact names, original definitions, coefficients, degrees, operand
premises and source/configuration/dependency evidence.

This completes the source work for batches B-C and the six special-candidate
dispositions, with related context/raw-power/dependency contracts. It does
**not** close R10.1, A6e.2, either whole-price asymptotic or the full goal.
Next are the original-input size profile and complete primitive coverage
(E), followed by the full model acceptance (F). See the
[ordered plan](PURE_MATH_ROUNDS.md).

## Fixed control-cost frontier

| Module | Exact endpoints | Source families covered |
| --- | ---: | --- |
| `CurveArithmeticClassicalControls` | 36 | Trial/next-prime guards, selection, integer-root policy, division/derivative/modulus preparation, CRT and source counters. |
| `CurveArithmeticEntryControls` | 12 | Original field-entry byte/screen/split/witness fees, point scanning, point keys, matching arithmetic and single-candidate checks. |
| `CurveArithmeticControllerControls` | 16 | Global/cache/pending administration, ordered CRT, partitioning, signed finishing and scalar/singleton preparation. |
| `CurveArithmeticGeneratorControls` | 24 | Generated layout/seed/height controls, both eta seeds, coefficient buffers, Newton writes and series exact-division/multiply controls. |
| `CurveArithmeticAtkinControls` | 11 | Candidate discriminants/proper orders/traversal, degree/divisor units, Frobenius and whole-parent boundaries. |
| `CurveArithmeticElkiesControls` | 38 | Kernel/ODE/partial/Vélu/root/sign/scan/tangent/Tonelli and raw-integer-power controls. |
| `CurveArithmeticProgramDependency` | 14 | Static height/price congruence, execution-field independence, all four concrete instruction-price dictionaries and program-sum composition. |
| `CurveArithmeticContextModel` | 10 | Both coefficient contexts, signed-modulus rejection, schoolbook alias, actual raw powers and counter-bit-width bridges. |
| **Total** | **161** | **137 fixed frontier conversions plus 24 producer/dependency contracts.** |

The [B map](../outputs/research/mathematics/arithmetic-control-b-model-map.json)
has exactly the 64 original B identifiers; the
[C map](../outputs/research/mathematics/arithmetic-control-c-model-map.json)
has exactly the 73 original C identifiers. Every conversion is a theorem
about the original definition, with fixed input-independent coefficients
and degrees in `cost <= C*(size+1)^D`. The kernel checks expanded formulas
against those definitions. Successful generation or a syntactic match is
not accepted as mathematical evidence without the source/name checks.

Operand premises distinguish bit lengths from numeric counts. An actual
field value `p` is bounded through `p.size`; an unbounded field value is
never assumed at most its bit length. Raw integer powers retain the full
numeric exponent, whereas modular binary powers use exponent bit length.
Compound/nested bit-width premises remain explicit where present; E must
derive them from original inputs using the producer and width laws.

## Why two cost getters disappear from the static-price graph

The original 991-definition inventory follows every argument of record
constructors. `SEAClassicRawWork.arithmetic` contains execution, height
and price functions, so the inventory also reaches actual execution
bodies even when a static budget reads only height and price.

`height_budget_congr` and `height_execute_irrelevant` prove that the static
height-program budget depends only on its height and price fields.
`classic_height_projection`, `classic_price_projection` and
`classic_budget_execute_independent` apply this to the actual source
arithmetic record, for arbitrary host/input values with fixed static
parameters. They do not assume execution costs zero. Existing R9
execution-to-budget theorems still account for actual execution.

The retained graph check removes only the edge from
`SEAClassicRawWork.arithmetic` to `SEAClassicRawWork.execute`. Both
`SchoofBinaryPowerWork.Report.cost` and `Step.cost` then become unreachable
from all four public static prices. This traversal corroborates the
checked field-dependency law; traversal alone is not a semantic proof.
No false uniform bound on an arbitrary report or multiplier callback is
introduced. Actual executed modular powers also retain the already
checked `CurveArithmeticPowerPrimitives.scalar_actual_cost` contract.

The graph contains exactly five concrete dictionary constructors:
the classic height/price record and the scalar, regular-scalar,
regular-jet and quotient instruction-price tables. Four literal dispatch
theorems expose the latter tables' real primitive-price expressions.
Unsupported-operation zero branches are retained as source dispatches;
they do not assert successful output. Existing parent laws retain the
actual operation/domain and rejection contracts.

The six original special candidates now have explicit dispositions:

| Candidate | Checked disposition |
| --- | --- |
| `SEAHeightProgram.Arithmetic.price` | Actual classic record projections and budget dependence on height/price. |
| `SEAProgramWork.price` | Exact dispatch for every concrete table; generic sum/composition law still requires the actual per-instruction primitive bounds. |
| `SEASeriesReductionWork.budget` | Uniform `111*(size+1)^2` context budget and actual reduction cost, both integer/modular modes. |
| `SchoofSchoolbookWork.charge` | Source alias connected to the `4*(size+1)^2` scalar bound. |
| `SchoofBinaryPowerWork.Report.cost` | Getter below the unused execution field in this static-price inventory. |
| `SchoofBinaryPowerWork.Step.cost` | Same checked dependency boundary. |

Additional producer laws bound signed context validation, including
rejection, by `28*(size+1)^2`; raw-power budget/actual work by
`83*(size+1)^5`; and actual raw-power output height by `2*(size+1)^2`.
The width bridges prove `(2*n).size <= n.size+1` and the required nested
count-size bound. No successful context, report or measured fee is
supplied as a premise.

## Evidence and remaining gate

```text
python -X utf8 outputs/research/mathematics/checkpoint_arithmetic_controls.py verify
```

The receipt separates final zero-diagnostic checks, exact-source lower-cap
memory failures and development failures/warnings. The isolated E4 probe
identified excessive definitional reduction when literal majorants were
checked before their coefficient/degree arithmetic was canonicalized.
The successful proof infers each application, normalizes its closed
coefficient/degree arithmetic, then checks the next application. The
default heartbeat limit is retained; redundant leaf normalizations were
removed without disabling linters. Probe source/log evidence remains
under outputs and the temporary probe was removed from the Lean roots.

Final source checks cover 36 endpoints at 2048 MiB and 125 at 3072 MiB,
with every exact-source 2048 MiB memory failure retained. The final source
passes total 288.151 compiler seconds. The fresh 161-name query passes at
3072 MiB in 23.639 seconds after its retained 35.324-second 2048 MiB memory
failure. These are compiler timings, not measured active development time.

The 88-endpoint primitive component remains separately checked and pinned.
Its source/prerequisite evidence is reused by exact hash; no fresh combined
mathematical source rebuild is claimed. R11 owns that final build, and the
published combined baseline stays 8,691.

**E-F remain open.** The initial lexical frontier is not a proof of every
primitive family occurring in all four original-input prices. E must
classify the complete remaining graph, derive every operand/count/height
premise from the multivariate original-input profile and compose the real
concrete providers. No generic callback-price premise can stand in for
that work. F then audits the complete model before R10.2/R10.3 prove the
end-to-end asymptotics.

No native code changed or executed, no global challenge runner ran and
all six delegated source hashes remain pinned and excluded. The full
goal remains active, including separate delegated requirements.
