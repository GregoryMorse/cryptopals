# R9.1: auxiliary parameters in the complete prices

Checkpoint: 2026-11-14. **R9.1 remains open.** Its first component has
eight source-checked endpoints in `CurveAuxiliaryCrtPrice`, committed in
`1d331882`, with a fresh eight-name standard-axiom query. Both source and
query passed at a 2048 MiB compiler limit. See the
[component receipt](benchmarks/curve-auxiliary-crt-source-checkpoint.json).
The [complete R8 milestone](CURVE_AUXILIARY_PARAMETERS_WORK.md) stays closed.

## Checked cumulative CRT price

Let `I(b,w)` and `A(b,w)` be the existing manual inverse and arithmetic
budgets. The actual range-checked CRT row allowance is

`R(b,w) = (2*w+1)^2 + 3 + I(b,w) + A(b,w) + 8`.

For an arbitrary auxiliary list `qs`, initial width `b`, per-auxiliary
width at most `w`, and `m=qs.length`, the checked result is

`moduliBudget(qs,b) <= m*R(b+m*w,w)+1`.

If `m<=k`, monotonicity gives `moduliBudget(qs,b) <= k*R(b+k*w,w)+1`.
The accumulator grows at every source step; the bound does not incorrectly
reuse the original width. The terminal unit fee, guards, actual manual
inverses, arithmetic and loop administration are retained. No primality,
successful inverse, trace or probability hypothesis is required for these
budget inequalities. The existing source-cost theorem supplies range checks
when the bound is applied to executed residues.

The eight endpoints prove inverse and arithmetic monotonicity, row monotonicity,
the auxiliary width sum, cumulative cap transport, uniform-price monotonicity
and both exact-count/bounded-count CRT allowances. The initial failed
development check and its normalization repair are retained separately from
the passing source/query records.

## Actual consumer graph

| Consumer | Parameters still to replace | Existing generated producer / next transport |
| --- | --- | --- |
| `SchoofCounterBoundaryWork.budget` | Selection-input count; selected step list; cumulative CRT/final-recovery widths | Actual generated classical/odd inputs; `SchoofCounterSelectedWork.selected_indices` and `selected_length`; R8 classical agreement. |
| `SchoofCounterInterleavedWork.budget` | Per-step residue sum and `moduliBudget` on selected indices | The checked CRT transport above; generated count/width producers next. Per-step degree/raw-height bounds remain R9.2. |
| `SchoofCounterGeneratedCore.extraBudget` | Original target/cutoff | Already computed from the actual root policy and `L(p)`; preserve once-only selection/search pricing. |
| `SEAControllerGeneratedEntry.budget` | Actual typed selected list and controller limit | `generated` yields `ReadyPrefix`; its length/bounded/indices facts supply the list envelope. |
| `SEAUniformControllerCalls` | Selected count/maximum/bit widths inside resolve, finish, transition, refinement and tail prices | Derive original-field envelopes, then prove the required scalar-price monotonicity. |
| `SEAUniformAdministration` | Pending/cache/read/slot/refinement/matching counter prices | Transport the generated selected length/maximum to each complete price; preserve both verification policies and all rejected/deferred work. |

With `n=p.size` and `L=65536+16*n`, the next proposed conservative common
count is `n+6`, width `L.size`, and cumulative CRT width
`1+(n+6)*L.size`. **These generated-list substitutions are not yet checked.**
They must follow from both original stopping targets `B<=4*p`, the actual
fuel/allowance reports and the classical agreement, rather than premises
supplied by a caller.

The classical input list includes the final unused candidate, bounded by
`2*L`; the emitted residue indices are bounded by `L`. Keep them distinct:
the unused search is paid, but it is not an extra CRT/residue call. The odd
mode and SEA use their actual typed preselected return.

## Remaining exit

1. Prove the actual classical/SEA list count, emitted maximum, width sums,
   tested/skip and product envelopes from original field bits.
2. Wire them into the actual complete prices, including cumulative CRT and
   the pending/cache/read/slot/resolve/finish/counter monotonicity. Do not
   leave favorable counts or unpriced search/residue bodies as premises.
3. Audit the complete R9.1 producer graph, explicitly identify the residual
   R9.2–5 degree/raw-height/state parameters, publish the full receipt and
   commit before continuing R9.2a.

This is one checked component, not another acceptance-round exit. The
[plan](PURE_MATH_ROUNDS.md) retains 20 rounds. R9/R10/R11 and delegated
whole-parent probability obligations remain open; the published combined
baseline stays 8,691 pending R11.
