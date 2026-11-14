# Quotient unit-query and Frobenius input prices

Checkpoint: 2026-11-14. **26 endpoints in two modules pass**, including
a fresh full exact-name standard-axiom query. See the
[receipt](benchmarks/curve-quotient-image-prices-source-checkpoint.json).
This closes the norm/unit-query and seed/image component within
**R9.2b, which remains open** in the [execution plan](PURE_MATH_ROUNDS.md).

## Quotient query contract

`CurveQuotientQueryInputPrices.queryPrice(H,W,Q)` bounds the complete
source unit-cache query from bit/width and call-capacity envelopes.
It includes full reference-cache equality/search, the recomputed pair
norm, manual polynomial Euclid/inverse, reconstruction/comparison and
all failed inverse prefixes. There is no successful-unit or warm-cache
premise. Raw modular sums have their extra bit charged before reduction.

Every context degree follows from its proved width invariant. For the
actual Elkies context, the source low-array producer derives

`H=max(p.size,max(a.natAbs.size,b.natAbs.size))+1`, `W=max(4,D+1)`.

The original-context theorem supplies this height/width substitution.
`Q` is an internal call-capacity parameter: the remaining scan/trace
composition must supply its bound from original inputs. This component
does not silently turn an observed query count into a public parameter.

## Actual Frobenius schedules

`CurveFrobeniusInputPrices` bounds the actual scalar and pair binary
powers, projections and both native image policies. C#'s repeated X/Y
getters and pair powers remain paid; Python's prepared reads, two scalar
powers and projection remain separate. Their uniform envelope is the
maximum of the two source-specific static prices, not a supplied fee.

The seed is a separate execution and is charged separately from the
image. The actual retained-image theorem uses the context's proved
height/degree/width invariants, including the source exponent-bit
allowance. Its original-context join derives all these arguments from
`p,a,b` and the low-array producer; no observed exponent or returned
image size is a price premise. Original signed `a,b` remain in `H`.

## Evidence and boundaries

| Module | Endpoints | Checked consumer |
| --- | ---: | --- |
| `CurveQuotientQueryInputPrices` | 14 | Raw sums/negation, pair norms, full Euclid/inverse, reference-cache queries and actual original-context joins. |
| `CurveFrobeniusInputPrices` | 12 | Full pair/scalar powers, both getter/projection/image policies, separate seed and actual retained-image joins. |
| **Total** | **26** | Query/image component; scan, sign and recursive-parent composition remain open. |

Lean 4.35.0-rc3 source checks have zero diagnostics. Both sources, all
26 endpoints, passed at 3072 MiB after their retained exact-source
2048 MiB memory failures. Passing source checks total 39.794 compiler
seconds. The fresh full 26-name query passed at 3072 MiB in 17.858
seconds after its retained 116.254-second 2048 MiB memory failure.
The receipt pins 1,883 reused prerequisite sources, the prior receipt
chain and all six unchanged delegated files. No native code changed.

```text
python -X utf8 outputs/research/mathematics/checkpoint_quotient_images.py verify
```

Earlier native/allocation evidence retains its explicit domain. These
component checks are not R11's fresh combined build; published baseline
stays 8,691. Continue R9.2b with coordinate/sign/scan and retry-parent
prices, remaining Atkin/exact/classical residue inputs, then complete
per-auxiliary composition. Global retained state belongs to R9.3;
A6e.1/A6e.2 and the full 1–66 goal remain open.
