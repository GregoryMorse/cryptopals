# P25 repair: finite interval-walk mathematics

Status: **K1-K2 checked; K3 open** inside **R10.4c.1/C1.D4**.

The existing `checkedKangarooOrFallback` theorem proves exact recovery for
any supplied fast candidate when the complete fallback covers the interval.
It does not itself define or prove the paper's accumulated-distance walk.
The required P25 subset explicitly includes that invariant and collision
reconstruction. Keeping the whole-route guarantee is necessary; replacing
the walk mathematics by an arbitrary candidate is insufficient paper coverage.

For any commutative group, base `g`, deterministic jump function `j` and
state `(P,d)`, the step is `(P*g^j(P),d+j(P))`. Prove the computed finite
walk preserves `P=origin*g^d`, its distance and step bounds, and the identity
`g^(B+tameDistance-wildDistance)=target` when the two walks meet and the
subtraction is nonnegative. Define the actual capped chase, checking after
each update, with the distance guard and final inclusive-interval/power
check. Rejection, zero fuel and escaped walks are ordinary finite branches.

Execute these packages in order:

1. **K1, walk core.** Define the step, tail-recursive tame walk, capped wild
   chase and candidate guard. Prove invariants, collision reconstruction,
   return soundness and finite distance/update bounds for every jump schedule.
2. **K2, complete interval route.** Compose computed chase with the existing
   manual shifted BSGS program. Prove soundness, complete recovery on a
   covered interval shorter than the base order, and separate finite walk
   and BSGS table/probe bounds. No distribution premise is needed.
3. **K3, paper acceptance.** Pin the new exact source/name/axiom evidence in
   the P25/P26/P27/P31 matrix, retaining the paper's heuristic landing model
   as an approximation and the fallback's actual work and storage costs.

## Checked source component

`FiniteIntervalWalk` proves fourteen general results: cached-jump update
refinement, the group/distance invariant, monotone and bounded distances,
the tame/wild starting invariants, collision reconstruction and candidate
soundness, the actual capped chase, its fuel/distance bounds and its exact
collision return. The guard precedes each update; collision checking follows
it and includes a final overshoot. Zero fuel and rejected collisions return
normally. The positive-jump distance bound is explicit and separate from
the unconditional finite-fuel bound.

`CompleteIntervalWalk` proves six results for the computed source: trial
soundness/work, interval-power uniqueness, final soundness, complete recovery
and separate work bounds. For every deterministic jump function, any interval
`lower <= exponent <= upper` shorter than the exact base order, and target
`g^exponent`, the program returns that exponent. The secret is absent from
the executable definitions. Invalid reversed intervals reject. Finite-walk
failure, including zero configured fuel, invokes the complete manual shifted
BSGS program. Its whole wrong-or-no-result event is empty on the admitted
domain, without a fast-walk population law.

The cost pair bounds walk updates by `tameFuel+wildFuel` and BSGS table/probe
iterations by `2*(floor(sqrt(upper-lower))+1)`. Power construction, integer
roots, inverses, concrete table representation, memory allocation and physical
time retain their existing component models; no expected constant-time hash
or square-root worst-case slot-probe claim is added. The fast walk uses fixed
many state registers and its jump table; the completion uses a square-root
number of baby entries. Existing configured-array results separately price
worst-case collision probes.

All twenty exact names pass a fresh standard-axiom query. Both source checks
have zero diagnostics. Final compiler times are 10.033 and 17.033 seconds;
the query is 17.066 seconds. OS caps are 3072/4096/4096 MiB with peaks
2358.824/4036.207/4029.559 MiB; Lean's internal cap stays 2048 MiB. The exact
contained-import cap baseline and all failed development records are retained
in the [component receipt](benchmarks/interval-walk-proofs.json).
No native source changed or executed in this repair.

```text
python -X utf8 outputs/research/mathematics/checkpoint_interval_walk.py verify
```

The component closes K1-K2, not K3 or the four-paper unit. Later scope acceptance
is recorded in its own manifest; this source checkpoint remains immutable.

Additional focused allowance: **0.5-1 hour plus build waits**, a low-confidence
repair allowance. The open unit becomes 1.75-3.75 hours, R10.4c becomes
2.5-6 hours and the remaining queue becomes **7-15 hours**. No new round or
unit; retain the open-gate reserve until the complete four-paper unit passes.
Use one compiler and retain the same live source/import hashes. Exact
contained-import memory evidence may justify the already measured 3/4 GiB
OS caps while keeping Lean's internal cap at 2 GiB.

This worksheet concerns group arithmetic only. It introduces no protocol,
oracle implementation, cryptographic sampling assertion or native runtime
claim. The 2^-128 engineering target is met mathematically by proving the
whole failure event empty on the admitted complete-search domain; the
approximate fast-walk probability is not promoted to an exact bound.
