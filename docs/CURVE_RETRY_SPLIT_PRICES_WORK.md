# Complete retry split-envelope input prices

Checkpoint: 2026-11-14. **Nine endpoints in one module pass**, including
a fresh full exact-name standard-axiom query. See the
[receipt](benchmarks/curve-retry-split-prices-source-checkpoint.json).
This closes the split-envelope component of **R9.2b, which remains open**
in the [execution plan](PURE_MATH_ROUNDS.md).

`CurveRetrySplitInputPrices.splitPrice(H,W)` bounds the actual
`SchoofRetryUniformBudget.splitEnvelope(origin,ctx)` for both contexts
at proved height/width envelopes. It pays the recomputed failed-coordinate
norm and gcd, coefficient gcd, proper-factor validation, selected-root
inverse/negations/products/comparisons, root-square validation and both
child-constructor allowances. Rejected factors, signs/roots and discarded
work remain covered; a successful split or selected sign is not assumed.

The two constructor slots use the already checked bound on the actual
existing finite constructor cap. No new maximum over complete executions,
observed child array or caller-provided price is introduced. The original
Elkies context joins derive

`H=max(p.size,max(a.natAbs.size,b.natAbs.size))+1`, `W=max(4,D+1)`

from the prime-field low-array producer and `low.length<=D`. Those
producer premises remain visible until instantiated by the source parent.
Both native policies retain their separately executed root/constructor
checks. The visited-node work and full recursive retry sum are separate
consumers of this split-envelope theorem.

The nine endpoints cover gcd/factor monotonicity, complete gcd and
coefficient-gcd prefixes, selected-root and square/sign budgets, the
actual full split envelope and its original-context join.

Lean 4.35.0-rc3 source and query checks have zero unexpected diagnostics.
All nine source endpoints pass at 3072 MiB after the retained exact-source
2048 MiB memory failure. The final source check took 19.767 seconds;
the fresh full nine-name query passed at 3072 MiB in 18.436 seconds after
its retained 59.490-second 2048 MiB failure. Development checks retain
their separate exact-source memory-retry evidence. The receipt pins
1,884 prerequisite sources reused by hash and the unchanged delegated
files. No native code changed.

```text
python -X utf8 outputs/research/mathematics/checkpoint_retry_splits.py verify
```

Earlier native/allocation evidence retains its explicit domain. These
checks do not replace R11's fresh combined source build; the published
baseline stays 8,691. Continue R9.2b with full coordinate/signed scan
visits, the existing finite retry-parent cap and initialized retry sum,
remaining Atkin/exact/classical residue inputs and per-auxiliary
composition. Global retained state remains R9.3; A6e.1/A6e.2 and the
full goal remain open.
