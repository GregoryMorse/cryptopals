# Complete original-input arithmetic model: R10.1

R10.1 is source-closed on the stated mathematical domains. The
[receipt](benchmarks/curve-arithmetic-model-source-checkpoint.json) passes
**304 exact theorem names in 25 mathematical modules**, plus two
definition-only modules. A fresh full literal-name standard-axiom query
passes at 3072 MiB in 11.132 seconds. All retained source compilations have
zero diagnostics, with 2,698 unchanged prerequisite source pins.

This reuses checked source compilations by exact hash. It is not R11's
fresh combined mathematical source build. The published baseline remains
8,691. A6e.2, paper coverage, complete publication and the full 1-66 goal
remain open. Next is R10.2's classical asymptotic/cardinality composition.

## Uniform model and original inputs

The majorant is `C*(S+1)^D`, with closed, input-independent natural C,D.
The shifted form covers S=0; the checked unshifted conversion gives
`(C*2^D)*S^D` for S>=1. Every witness is chosen before all input
quantifiers. The audit checks its literal coefficient and degree by `rfl`
in addition to querying the exported bound theorems.

Classical inputs use `S = p.size + H + rounds + cap + 1`, where the
original signed entry supplies `H = max p.size (max |a|.size |b|.size)+4`.
SEA uses the sum of field bits, signed height, verification terms,
effective matching limit, raw matching-input width, admission rounds and
sampler cap, plus one. Each coordinate has a checked original-input
producer. A negative supplied limit retains its signed width even though
its effective nonnegative limit is zero. Default matching is `p.size^2`.
No observed run, successful intermediate, report fee or callback allowance
supplies a size bound.

| Actual public price | Uniform degree | Checked endpoint |
| --- | ---: | --- |
| `CurveOriginalFinitePrices.classicalPrice` | 14 | `CurveArithmeticClassicalEnvelope.price_bound` |
| `CurveOriginalSignedInputs.price` | 14 | `CurveArithmeticClassicalEnvelope.original_signed_price_bound` |
| `CurveOriginalFinitePrices.seaPrice` | 29 | `CurveArithmeticSeaEnvelope.original_price_bound` |
| `CurveCanonicalSeaPrices.price` | 29 | `CurveArithmeticSeaEnvelope.canonical_price_bound` |

The receipt records the complete coefficients. They are algebraically
derived from the existing source prices, not fitted constants. The common
SEA coefficient is the maximum of independently checked default/supplied
witnesses; both have degree 29. Prime-field facts remain explicit SEA
domain parameters. Classical bounds retain all host/elementary/odd
policies; SEA retains both host and verification policies.

These are bounds on the complete static prices. R9's checked
[execution-to-price and cardinality joins](CURVE_COUNTER_PARAMETERS_WORK.md)
connect them to the actual entry reports, including rejected, aborted and
discarded work. R10.2-R10.3 export the corresponding asymptotic/cardinality
statements and canonical/configuration specializations. No field-bit-only
claim hides an arbitrarily growing public limit.

## Complete coverage and arithmetic schedules

The [source map](../outputs/research/mathematics/arithmetic-model-source-map.json)
records all four semantic witnesses and every disposition of the initial
143 candidates: 64 elementary classical/entry/controller costs, 73
generator/Elkies/Atkin costs and six producer/projection/alias cases.
The complete source-price theorems supply semantic coverage beyond that
lexical inventory. Definition traversal and construction traces corroborate
the proofs; neither is a coverage certificate on its own.

The model includes scalar normalization/inversion, polynomial multiplication,
division/gcd, binary powering, series operations, group operations, prepared
reducers and all control work. Raw integer powers retain numeric exponents;
modular powers retain exponent-bit schedules. Concrete program dictionary
projections are checked; unused execution fields are separated by proved
static-budget invariance, without asserting that execution is free.

Three further uniform preparation interfaces cover the actual quotient,
j-invariant and basis prices at degrees 18, 12 and 28. A register-envelope
theorem handles every old/written lookup index. Structural projection,
match, let/beta and exact list-length transport preserve original widths
instead of evaluating `Nat.size` or symbolic pricing arrays. The constructor
emits ordinary kernel-checked proof terms and rejects unsupported operations.
Its depth/node guards are 1,024/20,000; the retained depth-384 failure occurs
inside a fixed instruction list. The final SEA traces use 13,934 and 13,932
nodes. Neither proof requires an increased heartbeat budget.

The supported schedules are the implemented schoolbook/global quadratic
and checked Karatsuba/Newton/binary routines. Faster literature models are
not silently substituted. Mathematical/Python unbounded arithmetic and the
finite native representability domain remain distinct. The receipt retains
R9's native-domain and source/checker evidence; no native code changed or
ran in this work. Physical allocator/runtime behavior is not certified.

## Resource and verification evidence

Source endpoint caps are **147 at 2048 MiB, 153 at 3072 MiB and four at
4096 MiB**. Exact-source memory failures are retained. The full SEA source
failed at 3072 MiB and passed unchanged at 4096 MiB in 42.478 seconds.
Larger initial caps for the full-curve closure reuse the pinned unchanged
2048-failed import baseline; those are not exact-target 2048 MiB attempts.
The fresh combined 304-name query passes at 3072 MiB without a retry.
Active historical development time was not measured.

The fresh 48-name profile/classical checkpoint and full R9 verifier also
pass. Standard axioms only; no placeholders or custom axioms. All six
delegated hashes remain unchanged and excluded from imports/execution.
Verify the full model without importing native challenge code:

```text
python -X utf8 outputs/research/mathematics/checkpoint_arithmetic_model.py verify
```
