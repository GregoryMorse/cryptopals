# Complete checked-wrapper and Elkies-parent input prices

Checkpoint: 2026-11-14. **60 endpoints in six modules pass**, including a
fresh full exact-name standard-axiom query. The
[receipt](benchmarks/curve-checked-attempt-prices-source-checkpoint.json)
closes this component of **R9.2b, which remains open** in the
[execution plan](PURE_MATH_ROUNDS.md).

## Original inputs and complete checked tail

For original prime field `p`, signed coefficients `a,b` and level bound `L`,
the public formulas use

`H=max(p.size,max(a.natAbs.size,b.natAbs.size))+1`, `W=max(4,L+1)`.

The derivative is priced before reduction, including index products and
raw signed coefficients. Both derivative/cubic preparation slots, both gcd
slots and their length tests are paid. Empty derivatives and rejected gcd
prefixes are covered. The raw monic finish is bounded by array dimensions;
canonical output cells do not supply a bound on preceding temporaries.

The Bezout price retains internal raw Euclid, final divisions, scaling,
reconstruction and the independent external schoolbook verification.
Its common limit is derived from the kernel length and the derivative/
cubic bounds. It requires neither a successful inverse nor a supplied
Euclidean trace. Preparation already paid by the screens is not repeated.

`CurveDivisionInputPrices.freshPrice` bounds the actual fresh tagged
division-polynomial factory for either host. It consumes the proved memo
and degree suppliers and pays original signed input normalization, guards,
all reached odd/even assembly, cache access and finishing. Python's complete
fresh budget bounds C#'s smaller constructor/entry schedule as well.

Fresh membership uses this independent factory, polynomial division and
reconstruction, empty-remainder tests and normalization. The input width
is bounded by `max(L+1,L^2+1)`. It does not reuse the quotient factory as a
free membership oracle. The complete checked tail then consumes the
[already checked initialized-retry price](CURVE_ELKIES_RETRY_INPUT_PRICES_WORK.md).
Its public price contains no generated array, successful eigenvalue,
membership answer, match history, split transcript or caller-supplied fee.

## Actual outer wrapper, regular attempt and parent

`CurveCheckedAttemptInputPrices.checked_bound` bounds the actual public
wrapper on **arbitrary arrays bounded by `p.size`**, including empty and
wrong-shaped arrays, from their a priori length bound. The original
header, raw curve/discriminant work and shape guards remain paid. The
dependent tail is bounded only on the source's original reached domain;
its rejected-domain branch is zero. Small-field and invalid-level guards
are preserved rather than replaced by a fast-path success assumption.

The trace suffix includes manual inverse failure, unreduced product/sum,
normalization and final comparisons. Its modulus varies with the auxiliary
level; the proved comparison bounds the inverse's actual bit-size formula.

`regular_bound` removes the previously explicit checked-attempt remainder
from the complete regular-attempt price. It combines the checked proposal,
kernel construction, separate Velu, arbitrary-kernel wrapper and trace
suffix. `selected_regular_bound` instantiates the actual selected auxiliary
envelope, retaining its native selection-domain premise.

`CurveElkiesParentInputPrices.parentPrice` finally combines the complete
root prefix with **two full regular-attempt slots** and administration.
The existing source theorem derives that two-root limit; rejected first
attempts and early success both remain covered. Its complete-cost and
selected-parent theorems bound the actual parent, with every price argument
an original curve input or declared public level/verification setting.

## Evidence and remaining work

| Module | Endpoints | Checked consumer |
| --- | ---: | --- |
| `CurveKernelScreenInputPrices` | 8 | Raw derivative/normalization, both prepared screens and original-input gcd price. |
| `CurveBezoutInputPrices` | 12 | Complete raw Euclid, finish divisions and independent external reconstruction. |
| `CurveDivisionInputPrices` | 20 | Actual fresh tagged factory, all primitive/assembly/memo/guard prices and both hosts. |
| `CurveMembershipTailInputPrices` | 6 | Fresh membership and complete checked tail using the existing initialized retry price. |
| `CurveCheckedAttemptInputPrices` | 11 | Arbitrary canonical-size kernel wrapper, trace finishing, complete regular attempt and selected join. |
| `CurveElkiesParentInputPrices` | 3 | Complete actual two-root parent and selected join. |
| **Total** | **60** | Complete checked-attempt/Elkies-parent input-price component. |

All source checks have zero diagnostics under Lean 4.35.0-rc3. All 60
endpoints passed at 3072 MiB after retained exact-source 2048 MiB memory
failures. Final source passes total 133.405 compiler seconds. The fresh
full 60-name query passed at 3072 MiB in 19.403 seconds after its retained
8.376-second 2048 MiB failure. The receipt retains development errors,
superseded warnings/passes and their separate memory evidence. The draft
inventory's comment misclassification was corrected before acceptance.
These are compiler times; active development time was not measured.

The receipt pins 2,665 unchanged prerequisites and the earlier receipt
chain. All six delegated files remain unchanged and unexecuted. No native
code changed; earlier native/allocation evidence keeps its stated domains.

```text
python -X utf8 outputs/research/mathematics/checkpoint_checked_attempt_inputs.py verify
```

Continue R9.2b with Atkin, fresh exact/classical residues and the complete
per-auxiliary composition. Global retained state remains R9.3. A6e.1,
A6e.2, R11's fresh combined build and the complete 1-66 goal remain open;
the published combined baseline stays 8,691.
