# R9.2a: original-input eta generator bounds

Checkpoint: 2026-11-14. **R9.2a is source-closed in 136 endpoints across fifteen modules**,
with a fresh full exact-name standard-axiom query. See the
[receipt](benchmarks/curve-generator-input-bounds-source-checkpoint.json).
**Next: R9.2b**, in the [remaining plan](PURE_MATH_ROUNDS.md).

The preceding [auxiliary substitutions](CURVE_AUXILIARY_SUBSTITUTION_WORK.md)
derive the actual selected indices. This round applies them to both
coefficient contexts, both Newton orders and every complete generator
phase. No native algorithm changed.

## Original parameters and complete price

Put `F=p.size`, `L=65536+16*F`, `P=L+verification+2`, `E=L*P`, `K=L+1`.
For every actually selected auxiliary `ell`, its generated producer proves
`3<=ell<=L`. Its retained precision is at most `P`, expanded precision at
most `E`, Newton stages at most `K`, X degree at most `L+1`, Y degree at
most `L`, and row count at most `L+2`. The actual least eta multiplier is
at most twelve. Its nonmonotone dependence on `ell` is bounded explicitly;
it is not replaced by evaluating that multiplier at `L`.

`CurveGeneratorOriginalBounds.generatorPrice(p,L,verification)` is an
explicit finite arithmetic price in those original inputs. Its definition
contains source guard, preparation, multiplication, manual inversion,
binary/sequential powers, weighted rows, Newton/extraction loops, scans,
copies and normalization prices. It contains no generated coefficient,
measured output height, successful transcript or arbitrary fee callback.

The complete source entry is bounded for every prime level at least three,
including nonunit or inexact rejection. Successful norm coefficient and
row bounds retain the source's `ell<p` domain. The actual controller join
derives the selected level bound and sums one complete generation pass at
most `(F+6)*generatorPrice(p,L,verification)`. Counts of actual parent
generation calls and the remaining residue/attempt phases are composed in
R9.2b; this theorem does not silently assume a shared cache or free call.

## Raw heights and actual schedules

Seed and power bounds include the incoming operand before modular
reduction. For field-width cap `F`, precision `P`, input width `I` and
exponent `e`, the binary height cap is

`H=2*e*(I+F+1+P.size)+(I+F+1)`.

The price induction follows the literal halving loop and its bit depth.
It pays odd updates and every executed square, retaining the omitted final
square. It does not assume monotonicity of the irregular exponent-control
trace. The retained power-sum streams use their separate sequential
recurrence. The j basis performs its actual fresh binary powers.

The quotient/inverse/unit, reciprocal, E4/j-unit, basis and power-sum
caps feed the two actual Newton layouts. The polynomial order includes
the extraction-induced source slope; the series order includes its floor
carry and retained precision. Uniform bounds cover raw multiply/add
prefixes, shifted total prefixes, saved pivots before reduction, extraction
residuals, retained histories and the coefficient prefix of a rejected
division stage. Reached-history premises come from the actual computed
report. No accepted Newton run or supplied coefficient matrix is needed.

## Producer-to-consumer map

| Modules | Endpoints | Checked consumer |
| --- | ---: | --- |
| `CurveGeneratorLayoutBounds` | 17 | Actual least-s/pole/precision/expanded/stage/weight/source-index producers and original-level native temporaries. |
| `CurveGeneratorSeedBounds` | 15 | Quotient, reciprocal, weighted source slope and j-basis input heights in both contexts. |
| `CurveGeneratorSeriesPrices` | 9 | Raw multiplication, reduction, inverse guards/rows and complete irregular binary-power price. |
| `CurveGeneratorPreparationPrices` | 9 | Euler/E4/substitution, full quotient and full j-unit/basis preparation. |
| `CurveGeneratorPowerSumPrices` | 12 | Both retained sequential streams, scalar powers, weighted raw operands/index/setup and the whole power-sum budget. |
| `CurveGeneratorDivisionPrices` | 5 | Manual unreduced Euclidean entry, integer/nonunit division, denominator validation and rejected Newton-cell cost. |
| `CurveGeneratorNewtonBounds` | 8 | Generic resource interface, raw convolution and total-prefix heights. |
| `CurveGeneratorNewtonPrices` | 7 | Every generated multiplication, write/accumulation, setup, division and complete Newton loop. |
| `CurveGeneratorExtractionPrices` | 12 | Raw residual heights, signed degree controls, all rows, failed residual scan, outer growth and terminal guard. |
| `CurveGeneratorCoreInputs` | 8 | Actual configuration/source producers for both orders, matrix/extraction/output bounds and completed histories. |
| `CurveGeneratorCorePrices` | 9 | Both complete cores, normalization, metadata and the full generator body. |
| `CurveGeneratorOriginalBounds` | 8 | Original argument/primality validation, complete public generation, coefficient and row bounds. |
| `CurveGeneratorReachedBounds` | 4 | Actual completed-history supplier, raw multiplication/total prefixes and rejected-stage output. |
| `CurveGeneratorNativeInputs` | 3 | Native domain from original level/verification and its allocation inequality; actual parameter temporaries and the exact level-three allocation. |
| `CurveGeneratorGeneratedJoin` | 10 | Actual selected-list layout/cost/coefficients/rows/history/sum joins and the padded 32-bit allocation obstruction. |
| **Total** | **136** | Complete R9.2a source and full exact-name query exit. |

The generic `Sized` resource record is proved from the actual source
configuration. It is an internal theorem interface, not a public premise
about observed arrays. All complete prices are wired to those producers.
The original eta/norm/modularity results are reused from their closed
source receipts; this round does not replace them with finite fixtures.

## Native allocation boundary to consume next

`CurveGeneratorNativeInputs.original_domain` derives the generator's
signed-word and index domain from its **original** `ell,verification` and
`expanded(ell,verification)<=limit`, with the existing `288<=limit` domain.
It also derives every source scale/stage/index temporary. At level three,
the exact allocation is `3*(verification+3)`, so this is a meaningful
individual-generator domain.

The separately checked `padded_cutoff_not_32bit` theorem proves that
`L*(L+verification+2)>2147483647` for the globally padded cutoff at every
nonnegative verification setting. That loose arithmetic envelope therefore
cannot certify a 32-bit controller allocation. The abstract global-cap
native corollary is only a sufficient inequality for larger limits; it is
not used to claim C# 32-bit coverage. R9.2b-4 must derive a sharper bound
on actual selected levels or reconcile the exact supported allocation
domain, preserving the valid small-field/large-auxiliary fallback cases.
This is not an observed native crash or a counterexample to curve-order
correctness. C2 is inactive; this arithmetic-domain issue is assigned to
the existing parameter cards.

## Verification and remaining work

All source checks use Lean 4.35.0-rc3 with zero diagnostics. 126 endpoints
pass at 2048 MiB; the ten-endpoint generated-controller join passes at
3072 MiB after a retained exact-source 2048 MiB memory failure. Source
checks and the fresh full query have distinct records. The full query
passed at 3072 MiB in 50.085 seconds after its retained 8.849-second
exact-source 2048 MiB memory failure. The 2,626 prerequisite sources are
reused by exact hash; they are not reported as newly rebuilt. Earlier
prerequisites and unchanged native evidence are reused by hash; R11 is
the separate fresh combined source build. Development failures and
superseded warning checks remain separate from passing final checks.

R9.2b must consume this generator price while bounding root/ODE/kernel,
quotient/Frobenius/sign and retry/residue work. R9.3 handles retained global
state; R9.4-5 finish both fully substituted finite budgets and A6e.1. R10
still covers supported complexity, all 43 paper scopes, probability and
errata; R11 is publication. No whole SEA/1-66 closure, combined endpoint
increase or new distribution hypothesis is claimed here.

Verify with `python -X utf8 outputs/research/mathematics/checkpoint_generator_inputs.py verify`.
