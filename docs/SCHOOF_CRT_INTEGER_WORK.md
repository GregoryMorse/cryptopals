# Computed CRT and integer square-root work

**A6d.2d.1 is closed in 43 mathematical endpoints.** This component covers
the counter's supplied-residue integer postprocessing and handwritten
square-root work. The complete classical counter gate **A6d.2d remains
open** for the two-torsion/input checks and complete preparation/residue
generation composition described below.

All five source/audit families use Lean 4.35.0-rc3 with a 2048 MiB cap.
The arithmetic model charges an operation by the square of the combined
operand bit lengths, with explicit control allowances. These are
algorithmic integer-work theorems; they do not claim native instruction,
allocation, compiler or fixed-width API verification.

## The inverse gap and its resolution

The previous `EuclidInverseWork.wrapper_cost_bound` assumes
`value <= modulus`. That premise is appropriate for canonical polynomial
coefficients. It does not apply to a CRT call whose first input is the
accumulated product of many earlier primes.

`SchoofCrtInverseWork.wrapper_cost_bound` now separates that first input's
bit size `H` from the new modulus's bit size `E`. Its allowance is

```text
EuclidInverseWork.budget E
  + (H + E + 1)^2 + 2*(2*E + 1)^2 + 3*(E + 1) + 20.
```

Only initial normalization depends on `H`. Every generated remainder,
coefficient and Euclid multiplication temporary is bounded by the new
modulus. Rejection is included, and coprimality is unnecessary for the
work bound. The loop's returned option is proved equal to both existing
manual inverse definitions. A successful result is derived canonical;
no inverse witness is supplied by the caller.

## CRT update and generated loop

For a canonical state `0 <= trace < M` and a new modulus `ell > 0`, write
`H = bitlength(M)`, `E = bitlength(ell)`. Range-checked residues and the
computed inverse give these bounds before reduction:

| Actual temporary | Bit bound |
| --- | --- |
| `residue - trace` | `H + E` |
| `(residue - trace) * inverse` | `H + 2*E` |
| Reduced multiplier | `E` |
| `M * multiplier` | `H + E` |
| `trace + M * multiplier` | `H + E` |
| New modulus `M * ell` | `H + E` |

The unreduced CRT numerator is already nonnegative and strictly below
`M*ell`. The literal final remainder is still charged, as are both source
appearances of the product `M*ell` and conservative signed-normalization
costs. The local allowance is

```text
10*(2*(H + 2*E) + 1)^2 + 8*(H + E + 1) + 40.
```

`SchoofCrtLoopWork.run` generates its own inverse calls, updates and
report. Its work theorem includes invalid-residue and failed-inverse
prefixes; it assumes neither a successful run nor a successful inverse.
Starting from `trace < M`, every returned state is canonical, and its
modulus is exactly `M * product(actual supplied moduli)`. Both returned
integer sizes are bounded by the initial modulus size plus the sum of
the supplied modulus sizes. `range_checked_cost` removes residue values
from the numerical allowance: the recurrence depends only on the actual
modulus list and advances the accumulated bit bound after each step.

`run_eq_source` identifies the returned state with the existing
`SchoofSourceCRT.instructions` and `SchoofTraceCRT.accumulate` program.
The instructions compute all inverses themselves. This is a value
refinement, with costs attached to the actual fused host update order.
Native correspondence uses nonnegative canonical state/residue inputs
and auxiliary moduli at least two, as supplied by a prime prefix. The
mathematical inverse definition also admits modulus one; its behavior is
not claimed to match the native inverse's early domain rejection there.

`SchoofCrtRecoveryWork` composes that generated loop with the width guard,
signed centering and final absolute-value check. Both rejection branches
are charged. `recover_eq_source` proves exact existing-program erasure;
`recovers_bounded_trace` combines exact recovery with its complete
integer-postprocessing allowance under the existing residue/interval
hypotheses. This component does not assume a proposed curve order.

## Integer square root

`ManualSquareRootBitWork` bounds each generated division, sum, halving and
stopping comparison. It composes these with the existing logarithmic
iteration proof, including the final stopping round. With input and
initial-estimate sizes at most `h >= 2`, the loop costs at most

```text
(h + 2) * (4*(2*(h + 1) + 1)^2 + 12).
```

The value-start entry used by Python's manual route and C#'s manual
alternative includes the small-input guard. C#'s normal shifted start is
proved to be a valid upper estimate with at most the original input's
bit length. Its complete entry theorem additionally pays the bit-length
scan, exponent addition/halving and shifted estimate construction once.
The initial-estimate shift is mathematical integer arithmetic here;
native fixed-width shift-argument limits are outside this model.

## Exact proof inventory

All names below are in `Cryptopals.<module>`.

| Source | Endpoints | Theorems |
| --- | ---: | --- |
| [SchoofCrtInverseWork](../lean/SchoofCrtInverseWork.lean) | 7 | `mixed_division_charge`, `wrapper_cost_bound`, `terminal_refines_manual`, `inverse_eq_manual_nat`, `inverse_eq_manual_int`, `returned_canonical`, `generated_trace_bounds` |
| [SchoofCrtStepWork](../lean/SchoofCrtStepWork.lean) | 10 | `charge_bound`, `product_bits`, `signed_product_bits`, `natural_difference_bits`, `canonical_bits`, `quotient_canonical`, `numerator_canonical`, `step_eq_numerator`, `intermediate_bounds`, `arithmetic_cost_bound` |
| [SchoofCrtLoopWork](../lean/SchoofCrtLoopWork.lean) | 9 | `next_canonical`, `run_cost_bound`, `range_checked_budget`, `range_checked_cost`, `run_canonical`, `run_modulus`, `product_size_bound`, `run_output_bounds`, `run_eq_source` |
| [SchoofCrtRecoveryWork](../lean/SchoofCrtRecoveryWork.lean) | 5 | `centered_absolute_bound`, `finish_cost_bound`, `recover_cost_bound`, `recover_eq_source`, `recovers_bounded_trace` |
| [ManualSquareRootBitWork](../lean/ManualSquareRootBitWork.lean) | 12 | `generated_operand_bounds`, `round_cost_bound`, `cost_by_iterations`, `logarithm_bits`, `iterate_bit_cost`, `shifted_start_bits`, `shifted_start_upper`, `shifted_exact`, `manual_entry_cost`, `shifted_entry_cost`, `division_charge_monotone`, `shifted_complete_entry_cost` |

## Numerical source checks

[The isolated integer checker](../scripts/check_schoof_integer_work.py)
compares the models with literal Python/C# inverse, CRT-update and
square-root source fragments. Both trace and modulus updates execute and
are checked. The deterministic matrix passes **703 cases
per host**: 224 inverses including 105 nonunits, 133 accumulated CRT
updates, and 173 inputs for each square-root start. Inputs reach 2049
bits. Another 84 model checks cover centering and accepted/rejected final
guards. Python's `pow(..., -1, modulus)` and `math.isqrt` are independent
reference checks; the proof route uses the handwritten algorithms.
Native output agreement supplements the universal Lean proofs and does
not replace them with sampled evidence. This checker does not claim a
complete native counter arithmetic trace.

The checker is included in `python scripts/check.py`. Unchanged full
replays preserve [the receipt](benchmarks/schoof-integer-work-checks.json)
byte-for-byte. Only source fragments for integer mathematics execute;
the check performs no protocol or recovery experiment.

At the integer-component checkpoint, the [aggregate mathematical audit](benchmarks/mathematics-first-proofs.json) passed **5,939 exact endpoints** across **2,293 local source/audit modules**, with **2,300 main pins**, **58 focused receipts** and **2,411 distinct focused pins** current. The subsequent [two-torsion checkpoint](SCHOOF_TWO_TORSION_WORK.md) retains every endpoint and updates the current aggregate to **5,987 endpoints**, **2,305 local modules**, **2,312 main pins**, **59 focused receipts** and **2,425 distinct focused pins**, standard axioms only. Seven audit-configuration tests and lint/format checks pass. Every new source/audit/query keeps the 2048 MiB default; the existing Hasse exception is unchanged. The native integer replay is byte-stable. Source checkpoint: `2bc4553c`.

## Exact next mathematical obligations

1. **Closed A6d.2d.2:** the [48-endpoint two-torsion/guard composition](SCHOOF_TWO_TORSION_WORK.md)
   covers actual cubic/power/subtraction/gcd/parity work and raw signed
   post-primality curve guards, including rejection and zero differences.
   Primality-predicate/search prices remain explicit later components.
2. **Next A6d.2d.3:** compose full preparation and generated retry costs over
   the actual auxiliary list. Both current counter entries use fresh
   factories per odd prime; retained C# memo sessions are a separate API.
   Charge the actual fresh entries. Derive all width/height interfaces, add this CRT/root
   work and final order arithmetic. Charge source outer guards and both
   C# square-root calls in its non-elementary route. Python's odd-prime
   counter uses `Set5.arithmetic.integer_root(field, 2)`, whose degree
   guards, initializer and fixed-degree arithmetic must also be charged;
   the alternate manual square-root theorem does not erase those distinct
   source operations.
3. Continue to **A6d.2e**, **A6e.1**, **A6e.2** in the existing order:
   whole SEA controller/fallback cost, actual prime/degree parameters,
   then the supported end-to-end asymptotic.

The existing geometric/cardinality correctness proofs remain in force.
No cryptographic distribution or recovery-probability assumption is
introduced by this component.

The two-torsion and post-primality portions of the following original
handoff checklist are discharged by [the new 48-endpoint proof](SCHOOF_TWO_TORSION_WORK.md).
The field-validation predicate and auxiliary-search prices in the final
item remain explicit outer-counter/parameter components.

Original source details:

- Python constructs `(b % p, a % p, 0, 1)` directly. C# normalizes the
  original signed `[b, a, 0, 1]`. Derive width four and canonical cells
  while charging their different input-normalization work.
- Both powers use `[0, 1]` and exponent `p` modulo the cubic. Derive the
  result's canonicality and width at most three from the actual power
  report. Include its final unused square.
- Negation is a normalized polynomial call and addition is a normalized
  array sum. The fixed polynomial is not quotient-reduced again after
  subtracting `X`; use that actual arithmetic and its resulting width.
- Both native gcd calls take the cubic first and the fixed polynomial
  second. Preserve that order in the work recurrence. The existing
  parity theorem's gcd representation uses the reverse order, so its
  correctness composition needs the appropriate gcd symmetry bridge.
  The fixed polynomial can be zero when `X^p - X` vanishes modulo the
  cubic. Do not assume it is nonzero merely to apply the existing
  right-nonzero gcd-length lemma; the cubic's nonzeroness must cover this
  case as well. A concrete nonsingular example is `p=5, a=-1, b=0`:
  the cubic is `X^3-X`, the computed power is `X`, the fixed array is
  empty and Python's monic gcd returns the cubic.
- Charge terminal monic normalization and the literal length comparison.
  Derive the actual parity result from the computed arrays, rather than
  supplying successful gcd or polynomial-representation premises.
- The discriminant guard evaluates `4*a^3 + 27*b^2` on the original
  signed coefficients, before reducing modulo `p`. Its intermediate
  bounds therefore need a separate input-height parameter. Include
  zero-discriminant rejection and the small-field guard. Field validation
  and auxiliary-prime search remain explicitly priced components;
  neither accepted field primality nor the source's predicate cost
  follows from a CRT arithmetic theorem.
