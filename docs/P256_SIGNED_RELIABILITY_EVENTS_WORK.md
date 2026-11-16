# P41-R3: actual-output probability component

**The probability component passes:** 51 new declarations in six modules
have fresh source checks without diagnostics and a joined standard-axiom
audit. The exact project import closure has 574 sources, including public
imports. This is a component of P41-R3; its producer arithmetic/storage/work
gate remains open. The published combined baseline remains 8,691.

## Actual events and adaptive composition

The complete bad event is
`(standardRecover budget source publicPoint state).key != some secret`.
It includes a wrong scalar and no scalar. The checked full public-point
verifier makes the wrong-return event empty for every observation source
on the displayed canonical-scalar/public-point domain. Whole failure is
therefore exactly no answer, not merely an incorrect accepted answer.

The scan-prefix identities follow the actual early-stopping function.
An empty or singleton candidate list makes no further source calls.
Otherwise every attempt advances the budget, including unavailable point
proposals. A rival that remains beside the true label at the end implies
all budgeted attempts occurred. True-label loss has a first call that
removes it. The first bad outer stage has only good preceding stages and
no earlier successful public completion.

The two charged causes are:

- true-label removal at an actual attempted call;
- a rival remaining after the complete bounded scan.

Initial inclusion of the actual digit is derived from the canonical source
word, overlap path, signs, carries and numeric bounds. It is not an input
sampling assumption. Early public completion needs no future sample law.
The final composition uses at most 52 stages and 33 labels per stage;
using 33 rather than 32 rivals is a conservative bound.

`AlongLaw` is an explicit, recursively scoped theorem premise. At each
stage it concerns only histories whose preceding stages were good. It
states a per-attempt true-label rejection mass and a one-step contraction
of the event that both the true label and a particular rival survive.
It contains no successful scan, recovered prefix or proposed answer.
The source and state may depend on a complete random tape. No IID
assumption is introduced by the composition.

Availability and discrimination are separately represented. A measurable
useful distinction must keep the true label, remove the rival and use an
available attempt. If its mass is at least `d` times available mass, and
available mass is at least `a` times current survival mass, then the next
survival mass contracts by at most `1-a*d`. This permits a source-specific
law to account for failed proposals and uninformative replies explicitly.

## Checked whole-failure bounds

For per-attempt error allowance `e`, contraction `r >= 0` and `m` attempts,
the actual manual controller satisfies, under `AlongLaw`,

```text
Pr[wrong scalar or no scalar] <= 52 * (m*e + 33*r^m).
```

The engineering allocation is symbolic and finite:

| Parameter | Required law or proved allocation |
| --- | --- |
| Progress denominator | Explicit integer `1 <= B <= 2^32` |
| Survival contraction | At most `(B-1)/B` at each actual adaptive prefix |
| Attempts per stage | `m = 140*B` |
| True-label rejection mass per attempted call | At most `2^-175` |
| Total attempted calls | At most `52*m <= 2^46` |
| True-label loss allocation | At most `2^-129` |
| Rival-exhaustion allocation | At most `2^-129` |
| Whole wrong-or-none allocation | At most `2^-128` |

Bernoulli's inequality proves that one block of `B` attempts halves
survival. Repeating the symbolic block gives the tail bound without
evaluating enormous powers or enumerating any field. The `B=1` boundary
is covered separately. With exact true-label retention, the checked
alternative needs `139*B` attempts and no upper bound on positive `B`.

These are **conditional engineering guarantees**. Neither the paper's
empirical point yield nor the primitive operand-pair count establishes
the stated adaptive availability, separation or false-exclusion law for
a physical producer. No value of `B`, new empirical result or source-paper
probability is silently promoted into that law. Exact regional soundness
can support zero error, but it must actually hold on the source's region.

The modeled controller has no separate calibration phase. If a producer
uses rejected proposals or preparation, its adapter must report and price
those attempts. An unmodeled external abort cannot disappear from the
event accounting.

## Result map

| Module | New names | Checked contribution |
| --- | ---: | --- |
| `P256SignedScanPrefix` | 13 | Exact scan concatenation, prefix membership, first true-label loss, rival survival, actual running state and available distinction. |
| `P256SignedFailureEvents` | 8 | Exact bad-scan alternatives, singleton equivalence, full exhaustion and first bad outer-stage decomposition. |
| `P256SignedAdaptiveProbability` | 9 | Finite union bounds, separate availability/discrimination masses, adaptive contraction and tails, false-exclusion and rival budgets. |
| `P256SignedAdaptiveRecovery` | 6 | Canonical true-label inclusion, scan-to-stage bridge and whole adaptive good-data bound on the actual preceding-good histories. |
| `P256SignedReliabilityBudget` | 9 | Symbolic halving, integer attempt cap, both error allocations and exact-retention variant. |
| `P256SignedReliabilityGroup` | 6 | Actual manual-controller wrong event is empty, failure equals no answer, complete output-event bound and both engineering variants. |

Key public endpoints are `whole_failure_probability`,
`whole_engineering_bound`, `no_answer_engineering_bound` and
`exact_retention_engineering_bound` in `P256SignedReliabilityGroup`.
The standard curve and exact base order are instantiated through the
previously checked group/cardinality results; they are not new axioms.

## Remaining P41-R3 gate

Continue **P41-R3.4**, then its final acceptance check:

1. Refine one producer invocation into one explicitly bounded attempt.
   Price point proposals, rejected proposals, the retained prediction
   bits and their actual arithmetic, without hiding a search-until-success
   loop in a callback.
2. Compose those prices with the actual counted controller, the independent
   256-step manual public verifier and the existing raw scalar instruction
   counts. Specify the arithmetic model and word-size/cost domain.
3. Prove retained-state/storage bounds for that producer representation.
   Arbitrary state type `S` has no automatic storage bound.
4. Join exact source/name evidence, the conditional probability endpoints
   and the complete work/domain statement before accepting all of P41-R3.

No native challenge/protocol code changed or ran. Native source/adapter
binding remains separate, but the required arithmetic/work mathematics
above remains owned by this mathematical lane.

## Verification and resources

```text
python -X utf8 outputs/research/mathematics/checkpoint_p41_signed_reliability_events.py verify
```

The [receipt](benchmarks/p41-signed-reliability-events-proofs.json) pins
literal names, source/import headers, standard-axiom outputs, source
snapshots and all retained development/memory records. Five new sources
and the joined audit use Lean `-M2048`. The concrete group join passes
unchanged at `-M3072` after its retained identical-source `-M2048`
interpreter-memory failure. Every job ran serially within a 6144 MiB OS
envelope; maximum final measured use was **4940.590 MiB**. Final new-source
checks total **214.272 seconds**; the joined query takes **11.165 seconds**.
This is not an OS-level 2 GiB claim or R11's fresh combined source build.
