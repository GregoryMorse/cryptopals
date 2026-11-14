# Complete reduction and prepared-context input prices

Checkpoint: 2026-11-14. **20 endpoints in two modules pass**, including
a fresh full exact-name standard-axiom query. See the
[receipt](benchmarks/curve-prepared-input-prices-source-checkpoint.json).
This closes a quotient/preparation component of **R9.2b, which remains
open** in the [execution plan](PURE_MATH_ROUNDS.md).

## Both reduction branches and all original capacities

`CurveReductionInputPrices.dispatchPrice` bounds the actual source
dispatch from supplied bit, raw-input, count, degree and cache-capacity
envelopes. It covers both sides of the degree-96 switch without assuming
monotonicity across that switch. The fast branch retains preparation,
reciprocal/Newton extension, full products, saved convolution heights,
cell/finish operations and the short/long maximum. The long-division
branch bounds `count-degree` by the actual input-count envelope rather
than assuming monotonicity in modulus degree.

The resulting reduction, cubic-cache miss and modular product prices
derive every temporary from those input capacities. No successful
reduction, observed remainder length or supplied warm cache is used.

## Actual prepared contexts and retry constructors

`CurvePreparedInputPrices.initialPrice` covers the source's eager Python
and lazy C# policies, including their actual miss/preparation, product and
comparison work. `constructorPrice` also pays the original modulus
construction, manual inverse and both native normalization policies.

The actual `SchoofRetryUniformBudget.constructorCap` is bounded by this
uniform constructor price. The proof instantiates the existing finite
shape templates and their proved degree invariant. It does not introduce
a new maximum over complete executions or an unpriced callback.

For an actual Elkies context, source coefficient bounds give

`H=max(p.size,max(a.natAbs.size,b.natAbs.size))+1`

and `low.length<=D` gives `W=max(4,D+1)`. The original-context theorems
derive both parameters and export complete initial/constructor-cap prices
in `H,W`. Their prime-field and actual low-array producer premises remain
visible; the existing constructor supplies those producers in the parent
composition. Original signed `a,b` are retained.

## Evidence and remaining work

| Module | Endpoints | Checked consumer |
| --- | ---: | --- |
| `CurveReductionInputPrices` | 11 | Raw convolution, full Newton/fast reducer, guarded long division, degree-96 dispatch, reduction/miss and modular products. |
| `CurvePreparedInputPrices` | 9 | Both preparation policies, complete constructor, actual existing finite cap and original-context height/width joins. |
| **Total** | **20** | Reduction/preparation component; full per-auxiliary prices remain open. |

Lean 4.35.0-rc3 source checks have zero diagnostics: 11 endpoints at
2048 MiB and nine at 3072 MiB after a retained exact-source 2048 MiB
memory failure. The fresh full 20-name query passed at 3072 MiB in
17.480 seconds after its retained 94.146-second 2048 MiB memory failure.
Passing source checks total 173.168 compiler seconds; development
failures, including their separate memory-retry evidence, are retained.
The receipt pins 1,881 prerequisite sources reused by hash, its prior
receipt chain and the six unchanged delegated files.

```text
python -X utf8 outputs/research/mathematics/checkpoint_prepared_inputs.py verify
```

No native source changed. Earlier native/allocation evidence retains its
own domain. This is not R11's fresh combined source build; the published
baseline stays 8,691. Continue R9.2b with norm/unit queries, Frobenius,
coordinates/signs, retry-parent and remaining Atkin/exact/classical
residue envelopes, then compose complete per-auxiliary prices. Global
retained state belongs to R9.3; A6e.1/A6e.2 and the full goal remain open.
