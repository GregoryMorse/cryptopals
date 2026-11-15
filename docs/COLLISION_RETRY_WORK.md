# Bounded collision retries and fresh counter scopes

This checked component closes **R10.4b.3/D**. Its
[receipt](benchmarks/collision-retry-source-checkpoint.json) pins 21 exact
theorem names in `CollisionReliabilityController`, a fresh literal
standard-axiom query, source/import checks and memory evidence. The
[counting and selection component](COLLISION_UNIFORM_SELECTION_WORK.md)
and [amplification arithmetic](COLLISION_PROBABILITY_BUDGET_WORK.md) are
reused unchanged. Whole-construction probability acceptance is still open.

## What the controller computes

`retry` visits consecutive attempt indices, returns the first accepted
result and retains compression work from every failed attempt. General
theorems prove origin/soundness, the specified first-hit behavior and the
equivalence between no result and failure of every attempt in the bounded
range. With each attempt costing at most C calls, all outcomes cost at most
`attempts*C`, including exhaustion.

`retryPeak` propagates a supplied logical live-storage bound by maximum,
under sequential release between attempts. This models live cells rather
than allocator/GC peak resident bytes. Existing construction receipts
provide the relevant per-attempt/cache/storage counts; no native heap
verification is claimed.

`sourceAttempt` runs the source-shaped indexed cache/search and nine-batch
schedule, rejecting both no hit and an already-used parent. Its failure
event is **exactly** the event counted in the preceding component. Every
accepted triple contains two indices whose outputs equal the returned
parent, and that parent is outside the forbidden set. Its complete batch
work is at most `4*S` on the source-sized domain.

`scopedRun` supplies actual compression calls at encoded counter blocks.
It retains `(attempt, leftIndex, rightIndex, parent)`, so a later result
reconstructs the actual blocks for that attempt. The retry soundness
theorem verifies both reconstructed compression outputs and the accepted
parent. Its all-outcome work is at most `attempts*(4*S)`.

## Disjoint counter blocks

The mathematical counter is

```text
((task * retries) + attempt) * width + index.
```

Generic mixed-radix bounds and injectivity prove uniqueness of all three
coordinates for `task<tasks`, `attempt<retries`, and `index<width`.
The manual fifteen-byte encoder preserves that uniqueness when
`tasks*retries*width <= 256^15`. Different domain bytes give disjoint
blocks independently of the counter values. Thus counters cannot repeat
between admitted tasks or retries, even if compression states coincide.
Earlier doubled batches within one attempt still reuse the same prefix.

Kernel-checked capacity substitutions cover `1024*23*65536` search
coordinates and `65536*(128+10)` bridge coordinates. These are distinct
capacity statements; the bridge may use more than 65536 candidates and
must use its separately allocated domain/range. No integer wraparound is
assumed away.

## Remaining probability and native boundaries

Fresh counter inputs do not by themselves prove an IID output law for a
fixed concrete AES compression function. The forthcoming finite uniform
tree theorem must retain its conditional fresh-output law explicitly and
connect the actual retry failure event to that tree. It must derive the
admitted construction's parent/target counts, allocate every stage/merge,
duplicate-parent and bridge event, and prove the whole wrong-or-none bound.
This is **R10.4b.3/E**. The primary-paper/errata gate F follows it.

The present Python/C# routines have not been changed or executed. Their
required follow-up is to port the scoped retry controller, preserve the
attempt in its result, use the exact counter formula with field checks,
carry all failed-attempt work, and replace bridge budgets with the proved
occupied-target allocation. Keep the previously proved level-1 solver
admission exception. A final consolidated native handoff is required at F;
this document supplies the checked retry contract without changing the
earlier pinned handoff.

```text
python -X utf8 outputs/research/mathematics/checkpoint_collision_retry.py verify
```

The receipt records actual timings and peaks at OS 3072 MiB/internal
2048 MiB, using the contained budget import's retained exact lower-cap
failure. No combined publication count or complete challenge guarantee is
updated by this component.
