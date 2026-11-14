# R9.1: auxiliary parameters in both complete prices

Checkpoint: 2026-11-14. **R9.1 is source-closed in 90 endpoints across
nine modules**, with a fresh full exact-name standard-axiom query. See the
[receipt](benchmarks/curve-auxiliary-substitution-source-checkpoint.json).
The [complete R8 milestone](CURVE_AUXILIARY_PARAMETERS_WORK.md) remains
closed. **R9.2a is also [source-closed](CURVE_GENERATOR_INPUT_BOUNDS_WORK.md). Next: R9.2b**, in the [remaining plan](PURE_MATH_ROUNDS.md).

## Checked producer-to-consumer chain

Write `n=p.size`, `L=65536+16*n`, `k=n+6`, `w=L.size`.
These are derived from the actual generated selectors and both original
stopping targets `B<=4*p`; the caller supplies no selected array or
favorable count. Classical and SEA selected lengths are at most `k`,
emitted indices at most `L`, and total auxiliary bit width at most `k*w`.
The complete classical input also retains its final unused prime, bounded
by `2*L`. Selection pays for that input; residue and CRT prices do not
charge it as an emitted call.

| Checked module | Endpoints | Consumer contract |
| --- | ---: | --- |
| `CurveAuxiliaryCrtPrice` | 8 | Actual manual inverse/arithmetic/guard row price; cumulative width, arbitrary-list and bounded-count CRT allowances. |
| `CurveAuxiliaryGeneratedBounds` | 18 | Actual classical/SEA generated counts, emitted maximum, widths, sums, CRT and matching-counter cap. |
| `CurveAuxiliaryScalarPrices` | 16 | Normalization, inverse, CRT, signed lifting, ordering/partition/combination, restriction/product and finish monotonicity. |
| `CurveAuxiliaryResolvePrices` | 12 | Group setup, matching preparation/scan, singleton/guard/centering and whole resolver monotonicity. |
| `CurveAuxiliaryAdministrationPrice` | 8 | Pending, cache, read, slot, refinement/matching counters and collection administration; both verification policies. |
| `CurveAuxiliarySelectionPrice` | 7 | Actual skip/append/terminal selection price at uniform count/width envelopes. |
| `CurveAuxiliaryClassicalPrice` | 6 | Final-unused-input bound, selection/final recovery substitution and complete classical cost/cardinality join. |
| `CurveAuxiliarySeaPrice` | 8 | Actual complete collection/refinement/tail prices at original-field envelopes, preserving cardinality completion. |
| `CurveAuxiliaryOriginalPrices` | 7 | Both raw-input entries, admission/rejection/sampling/selector fees and accepted cardinality results paired with the new budgets. |
| **Total** | **90** | Full R9.1 exit, with the residual R9.2 mathematical leaves below explicit. |

## Cumulative and complete prices

Let `I(b,w)` and `A(b,w)` be the existing manual inverse and arithmetic
budgets. The actual range-checked CRT row allowance is

`R(b,w)=(2*w+1)^2+3+I(b,w)+A(b,w)+8`.

For every list `qs` with length at most `k` and each auxiliary width at
most `w`, the checked transport is

`moduliBudget(qs,b) <= k*R(b+k*w,w)+1`.

The accumulator grows at every source step. The terminal fee, guards,
manual inverse, arithmetic and loop administration are retained.

The classical complete price keeps its actual generated residue sum,
uses the count/input-width selection allowance, the uniform cumulative
CRT allowance and `1+k*w` for final modulus recovery. It retains both
root policies, final trace/order arithmetic and exactly one actual raw
search or odd-preselector price. `actual_order_with_budget` preserves the
existing curve-cardinality theorem.

For SEA, put `F=finishPrice`, `R=resolvePrice` at `(k,L)` and let `T` and
`U` be the source-defined transition/refinement administrative allowances.
The complete price is

`prelude + pointPreparation + leafSum + k*(T+U) + pending(k,L) + 2*F + R + 17`.

`U` includes all 25 fixed per-refinement administrative units, including
the three-unit residue wrapper. The outer 17 units are collection 4,
refinement 4, final tail 3 and controller 6. A checked sum transport bounds
the two actual row sums together; no positive match budget, successful
fast path or useful sampled point is assumed. Both verification modes
retain their actual generation and optional exact-refinement work.

Both original-entry theorems retain raw admission costs, sampled-word
shape, supported representability domains and all rejection paths. Their
accepted completion results have the same actual curve cardinality.
Actual primality remains the mathematical domain; this does not turn a
probable-prime Boolean into a primality proof or settle its delegated law.

## Explicit remaining mathematical leaves

| Remaining source-defined value | Assigned round and required substitution |
| --- | --- |
| `CurveAuxiliarySeaPrice.leafSum`: actual generated `SEAObservationStepWork.budget` | R9.2a relation precision, degrees, eta/Newton unreduced integer and modular temporaries; R9.2b root/kernel/quotient/Frobenius/sign/rejection/fallback prices. |
| `CurveAuxiliaryAdministrationPrice.refinementLeaf` | R9.2b the actual exact-residue budget when observations are unverified; zero only in the verified policy. |
| `CurveAuxiliaryClassicalPrice.residueSum` | R9.2b actual two/odd torsion, recursive retry, raw operands and complete residue prices. |
| Raw signed coefficients and retained caches/table/modulus/state quantities | R9.3 original `p,a,b` and public-limit envelopes, with every price argument mapped to a producer. |
| All leaf prices in one explicit original-input finite allowance | R9.4 composition and R9.5 complete graph audit. These close A6e.1 only after both complete budgets are wired. |

These are computed source functions on actual generated auxiliaries,
not arbitrary caller-supplied favorable fees. Keeping them explicit closes
the auxiliary-parameter round without claiming that degree/raw-height or
whole SEA complexity is complete. R10 still covers supported asymptotics,
all 43 required paper scopes, probability-event composition and errata.
R11 is the fresh combined source build/publication.

## Verification and handoff

Source checks cover 15 endpoints at 2048 MiB and 75 at 3072 MiB. Every
larger-cap source check retains its exact-source 2048 MiB memory failure.
The fresh full 90-name query checks standard axioms only; its actual cap,
timing and any exact-source memory retry are retained in the receipt.
Prerequisites and unchanged R8 native receipts are reused by hash, not
claimed as a fresh combined rebuild. Development failures are separate
from passing checks. Historical active development remains unknown.

No native algorithm changed. All six delegated source hashes match;
no protected code or global challenge runner was compiled/imported.
The published combined baseline stays 8,691 pending R11. No whole 1-66
completion or unconditional recovery claim is added by this round.

Verify with `python -X utf8 outputs/research/mathematics/checkpoint_auxiliary_substitution.py verify`.
Do not rerun older publication helpers after advancing. Continue R9.2a
from the actual generated relation leaf; retain the exact missing height
statement if a contingency is needed.
