# Complete original-entry Schoof complexity

R10.2 source-closed, 2026-11-14: **28 exact names in three modules**,
2,722 unchanged prerequisites and a fresh full standard-axiom query.
See the [acceptance receipt](benchmarks/schoof-complexity-source-checkpoint.json).
All source checks have zero diagnostics: two endpoints at 2048 MiB and
26 at 3072 MiB. The full name query passed at 3072 MiB in 40.218 seconds.
The two failed-development checks and one warning-bearing check are retained.

## Mathematical contract

This package composes the [complete R9 execution price](CURVE_COUNTER_PARAMETERS_WORK.md)
with the [R10.1 arithmetic model](CURVE_ARITHMETIC_MODEL_WORK.md). It does
not substitute an observed running time or a caller-supplied primitive fee
for an original-input bound. The priced report is the actual
`CurveOriginalSignedInputs.compute` report: `work + retained`, including
admission, selector construction, all torsion/sign/component attempts,
discarded recursive work, guards and CRT. These are arithmetic-model
charges, not a physical allocator or wall-clock certificate.

Let `n = p.size`, `alpha = a.natAbs.size`, `beta = b.natAbs.size`, and let
`r,c` denote the public admission-round and sampler-cap settings. Define

```text
H = max(n, alpha, beta) + 4
R = n + H + r + c + 1
C = 141833868333170326800595796773813542387041339749024956467548253125936
```

The existing expression certificate fixes `C` and degree 14. The new
original-entry theorems give, for every outcome,

```text
report.work + report.retained <= C*(R+1)^14 <= (C*2^14)*R^14.
```

`R >= 1` holds for all original inputs, so the unshifted threshold holds
everywhere. For any family of actual executions this gives formal
`IsBigO` in `R^14`. If an original-radius family has the explicit growth
bound `R(k) <= A*(k+1)^d`, its work is bounded by
`C*(A+1)^14*(k+1)^(d*14)`. The growth hypothesis concerns original inputs,
not an intermediate array or measured report cost.

## Canonical inputs and the same report's cardinality

When both signed coefficient bit widths are at most `n`,

```text
R+1 = 2*n+r+c+6 <= (r+c+6)*(n+1).
```

Thus the coefficient is explicitly `C*(r+c+6)^14`. Conventional residues
`0 <= a,b < p` imply the required width restrictions. For a family with
uniform bounds `rounds(k) <= r` and `cap(k) <= c`, the formal field-width
bound is `O(p.size^14)`, with unshifted constant
`C*(r+c+6)^14*2^14` and threshold `p.size >= 1`. Primality supplies that
positive width. Arbitrarily growing settings are not hidden in this
specialization; use the full radius or an explicit growth bound instead.

The paired cardinality/asymptotic theorems refer to the very same actual
report. They require:

- A prime modulus, supplied explicitly as `Fact (Nat.Prime p)` or as the
  family's `prime` field.
- The actual sampler table-word length, for every round/index.
- `host = true -> p.size <= 33550335`, preserving the checked native-domain
  restriction. The mathematical route with `host = false` has no such
  field-width bound.
- Actual admission acceptance for the cardinality component. The work
  bound itself covers rejection and exhaustion as well as acceptance.

Cardinality is `Nat.card` of the actual short curve's point type, not a
caller-provided expected order. The family structure stores original
inputs and tables; it does not accept a successful output or a work bound
as a field. Admission remains explicit: this package does not turn a
probabilistic precheck into an unconditional prime-field or sampling law.
Those mixed parent obligations remain delegated.

## Primary-paper comparison

Schoof's 1985 paper gives deterministic **`O((log q)^9)` bit operations**
in its abstract and Section 3, with the final summation on printed page
490. Its analysis separates polynomial degrees and field-operation bit
costs: it obtains eighth-power work per auxiliary and uses `O(log q)`
auxiliaries. [Schoof 1985, Section 3](https://pages.cs.wisc.edu/~cs812-1/Schoof85.pdf#page=8)

Our certified degree 14 is a conservative majorant for this implementation's
complete source-price model. It does **not** certify the paper's sharper
ninth-power bound, nor prove that degree 14 is necessary. In particular,
`CurveArithmeticPolynomialModel.gcd_bound` uses a common size envelope for
operand heights and widths, and `CurveClassicalRetryInputPrices.residuePrice`
retains its fully paid split/retry schedule before substitution of
`width = level^2 + 1`. This uniform-envelope calculation loses distinctions
that the paper's per-step accounting keeps. The complete source price also
pays retained and abandoned work. A tight ninth-power analysis of this
particular price is not established. This difference is not evidence of a
paper erratum. The scoped point-counting algorithm and exceptional branches
remain separate from the paper's unrelated square-root application.

## Source and evidence map

| Module | Contract |
| --- | --- |
| `CurveArithmeticSizeAsymptotics` | Natural-number bounds to real `IsBigO` in an original width; explicit positive-width threshold. |
| `SchoofOriginalComplexity` | Actual original-input majorants, signed/canonical specializations and the same report's cardinality. |
| `SchoofComplexityFamilies` | Actual execution families, original-radius growth and canonical field-width cardinality/asymptotic pairs. |

The checkpoint helper is
`outputs/research/mathematics/checkpoint_schoof_complexity.py`. It checks
source stability, exact names/order and allowed standard axioms, source/
configuration/dependency pins, the unchanged R9/native evidence boundary
and all six delegated hashes. It does not run native challenge code.
Prerequisites are reused by exact hash; R11 owns the fresh combined source
rebuild. Source caps and failed-development evidence are retained separately.
Larger initial caps for the full-curve roots reuse a pinned unchanged import
baseline that exhausted 2048 MiB; this is not an exact-target 2048 MiB attempt.
The thin asymptotic helper starts at 2048 MiB.

R10.3 next: the deterministic SEA-controller bound and the separately
conditional faster literature claims. A6e.2, final publication and the
whole 1-66 goal remain open.
