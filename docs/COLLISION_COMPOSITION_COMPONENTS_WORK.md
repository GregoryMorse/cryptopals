# Retry probability and generated construction components

This component supplies **51 checked theorem names in five modules** inside
the still-open **R10.4b.3/E**. The
[receipt](benchmarks/collision-composition-components-source-checkpoint.json)
pins a fresh literal standard-axiom query, zero-diagnostic source builds,
imports, development failures, caps and timings. It reuses the accepted
[retry](COLLISION_RETRY_WORK.md), [counting](COLLISION_UNIFORM_SELECTION_WORK.md)
and [budget](COLLISION_PROBABILITY_BUDGET_WORK.md) components.

**The whole challenge-level probability connection is not yet accepted.**
The exact remaining contract is at the end of this document. These
components are substantive inputs to that connection, not a substitute
for it.

## E1: exact local probability and adaptive composition

`CollisionRetryProbability` defines a finite tape consumed by the actual
bounded retry controller. A bijection identifies its complete no-result
event with tapes on which every source attempt fails. This proves the
exact count `bad_attempt_count^attempts`, including duplicate-parent
rejection. The earlier `1/64` rate then gives a **23-attempt failure bound
of 2^-138**. Both integer and exact rational statements are checked.

`CollisionFiniteProcess` defines the exact failure probability for a
conditional-uniform finite kernel. Its choice type and population may
depend on the current state. The proof permits adaptive continuation,
requires positive choice populations and an invariant preserved on every
successful step, and counts immediate failure as well as later failure.
It proves the sum bound `steps*epsilon`, then the exact allocation
`1024*2^-138 = 2^-128`. Independence between failure events is not assumed.

The local rate is derived from exact source-tape counts. The generic
finite-process theorem has an explicit per-state hazard premise; applying
it to the complete generated solver still requires the client/process
refinement described below. The generic theorem alone is not that solver
guarantee.

## E2: retries inside the actual construction mathematics

`CollisionRetryDiamond` generates pairwise levels with a checked retry
choice interface and a unique task number for each merge. The source
instance uses actual scoped compression calls and reconstructs the
returned blocks with their saved attempt number. Its soundness premise
is discharged by the checked source retry implementation, rather than
being left as supplied valid collision pairs.

The generated levels satisfy the existing diamond certification, saved
path and final-root invariants. Complete offline work is bounded by
`diamondMerges(depth) * retries * 4*S`, including failed attempts. Any
admitted build failure exposes an exhausted local retry with task below
1024 and at most 511 forbidden parents. A built diamond plus an online
bridge passes every saved-path/root/length/padding/digest guard. The whole
no-prediction event is exactly build exhaustion or bridge exhaustion.

`CollisionRetryExpandable` generates all short/long stages from the same
source-coupled retry choice. It checks stage chaining, all expansion
lengths, the actual binary length selector, fixed block widths and final
state. Its work bound retains dummy preparation and every failed retry:
`levels * retries * 4*S + dummyBlocks(levels)`.

The actual bridge/suffix assembly has equal length and ordinary padded
digest. A bridge block with domain 112 is absent from the target's domain
96; fixed-width flattening preserves the resulting byte distinctness.
Thus final equality/length/digest guards cannot introduce another failure
on the certified domain. The complete no-result event is exactly stage
exhaustion or bridge exhaustion. A stage failure exposes a source retry
at one of at most twelve task positions with an empty forbidden set.

These are new, retry-enabled mathematical constructors. The existing
Python/C# constructors have not been edited or executed in this workstream.

## E3: occupied targets and the bridge allocation

`CollisionBridgeProbability` identifies the good output symbols with the
actual last-write-wins target cache. Repeated indices do not increase its
occupied-state count. For `m>0` distinct occupied states it checks the
finite count and rational **2^-138** failure bound after

```text
ceil(S/m) * 138
```

fresh uniform bridge outputs. The candidate count is at most `S*138`,
even for a singleton target, and the source-sized counter range fits the
manual fifteen-byte field. Candidate length, block width and domain are
checked.

For second preimages, `levels>=2` proves that index `levels+1` is eligible
in the `2^levels`-block target, hence the occupied cache is nonempty for
every compression function, including repeated-state cases. The earlier
level-1 admission exception remains; it is not hidden by a calibration
step. Distinct diamond leaves give exactly `2^depth` occupied targets.
The source parameter bounds give at most 1023 merges plus one bridge,
or at most twelve expandable stages plus one bridge, within 1024 events.

## Exact remaining E4 contract

Before accepting E or a whole challenge guarantee:

1. Define the finite request/process interpretation of the two generated
   retry solvers, retaining their request context, fresh task/attempt
   indices, successful continuation and terminal result.
2. Prove correspondence with the checked constructors' actual success
   and no-result events, and derive the maximum request count. Do not
   replace this with a supplied no-hidden-failure or per-event-tail claim.
3. Discharge each reachable process hazard with `retry_23_probability`
   or `bridge_probability`, using the checked forbidden-parent and occupied
   target bounds. Keep the conditional fresh-output law visible; fresh
   input encoding does not itself prove a concrete AES output law.
4. Instantiate `engineering_128_bound`, join the deterministic final
   correctness results to the full wrong-or-none event, and publish the
   exact conditional whole-construction statement.

This is a bounded refinement/composition task inside the existing E card,
not a new distribution research problem. Reserve 1.5-3 focused hours plus
build waits for this connection, within the current provisional repair
allowance. F still owns primary-paper version/section checks, confirmed
versus suspected indexing errata and the consolidated native handoff.

```text
python -X utf8 outputs/research/mathematics/checkpoint_collision_composition.py verify
```

The full paper/law gate, A6e.2 and whole 1-66 goal remain active. No native
code ran or changed, no fresh combined mathematical build is claimed,
and no new combined publication count is reported.
