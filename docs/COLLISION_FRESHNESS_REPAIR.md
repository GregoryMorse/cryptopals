# Fresh bridge inputs after an arbitrary prefix

The **28-name allocator core now passes** inside R10.4b.3/E4a. Its
[receipt](benchmarks/collision-fresh-allocation-source-checkpoint.json)
pins the manual algorithm, source-domain bounds, exact-name standard-axiom
query and compiler evidence. The complete solver/process refinement remains
open: E4b must produce the actual query history and its stated count bound,
then use this allocator before instantiating the fresh-output law.

## Evidence and exact issue

[CollisionHerdingPublic](../lean/CollisionHerdingPublic.lean) currently
starts its bridge counter sequence at zero in domain 80.
[CollisionHerdingController.bridge](../lean/CollisionHerdingController.lean)
first computes the supplied prefix's state and then hashes its bridge
candidates. That prefix has arbitrary block content. The checked scoped
counter injectivity proves separation across task/attempt/index ranges;
it does not exclude an input already queried while processing the prefix.

A repeated deterministic compression input has its already observed
output. Assigning it a new conditionally uniform output is not justified
by an ideal random-function model. This is an input-freshness obligation,
not a claimed erratum in a paper and not a new concrete AES distribution
research problem.

## Bounded repair contract

1. Let K be a proved upper bound on previously queried blocks forbidden
   for the chosen bridge domain, and let N be the checked occupied-target
   bridge budget. Define a manual bounded scan of the first `K+N` encoded
   counters, skipping previously used blocks and returning the first N
   remaining blocks.
2. Under `K+N <= 256^15`, prove that at most K candidates are forbidden,
   using the checked manual encoder's injectivity on that range. Derive
   exactly N distinct returned blocks, freshness against the entire prior
   query set and validity of every counter. No calibration/rejection event
   is added.
3. Derive K and the field-room inequality from the admitted full execution,
   including prefix processing, offline work and any other prior query
   that can share the domain. State the ordinary length-field admission
   explicitly. Prefix content remains arbitrary; do not replace this repair
   with a restriction on which bytes may appear in the prefix.
4. Include the scan's membership/preparation work in the chosen arithmetic
   cost model. Only selected fresh candidates are compressed; preserve the
   checked bridge compression-call cap. Keep logical storage and native
   heap behavior separate.
5. Use this allocator in the generated request/process interpretation,
   then discharge the conditional-uniform bridge hazard with the checked
   occupied-target theorem. Supply the exact native follow-up at F.

## Checked allocator core

`indices_count` proves the finite counting argument under the explicit
field-room condition. Encoding is injective on the scanned range, so at
most K distinct previous blocks can exclude counters from a K+N-sized
range. Taking the first N remaining indices therefore returns exactly N.
`blocks_distinct`, `blocks_fresh` and `blocks_width_domain` transfer the
result through the manual fifteen-byte encoder.

The executable `manualBlocks` path uses explicit recursive membership and
deduplication. `manual_blocks_equivalent` proves its equality with the
finite-set specification; it does not enumerate a noncomputable set.
The membership routine uses at most K block-equality tests. Candidate
preparation uses at most `(K+N)*K` such tests, and deduplicating H historical
blocks uses at most `H*H`. These are conservative comparison counts, not
hash calls or native allocator/GC byte measurements. Only returned
candidates are later compressed.

`query_fresh` excludes every historical `(state, block)` input, even if
the current state equals a previous state. `prefix_count_from_padding`
derives `P<2^57` from the ordinary 64-bit bit-length admission.
`source_field_room` combines that with the admitted complete offline-call
and bridge budgets. `source_allocation` exports exact count, distinctness,
block width/domain and freshness on that mathematical history domain.
The full execution must still produce its history and discharge that
domain; this is part of E4b, not an assumed whole-solver success claim.

The source passes with zero diagnostics in 21.116 compiler seconds. Its
28-name standard-axiom query takes 8.753 seconds, peaks at 2354.312 MiB,
and uses OS 3072 MiB/internal 2048 MiB with the pinned contained-import
lower-cap failure baseline. No exact-target 2048 MiB attempt is claimed.
No native code ran or changed.

The allocation count N remains `ceil(S/m)*138`. This repair concerns the
inputs supplying those N samples, so its deterministic completeness adds
no probabilistic failure term.

## Schedule and acceptance

Reuse the checked **E4a allocator core**, then execute **E4b: actual history
producer and request/process refinement**,
then **E4c: reachable-hazard discharge and whole wrong-or-none bound**.
These are internal checkpoints in E4, not new acceptance rounds or work
units. Reserve an additional **0.5-1.5 focused hours plus build waits** for
the allocator/field-room repair, on top of the retained 1.5-3-hour process
connection allowance. E4 therefore has a provisional 2-4.5-hour envelope.

The whole conditional challenge guarantee remains open until the repair,
process correspondence and final composition pass. Existing Python/C#
sources were inspected only through the earlier pinned interface evidence;
they have not been changed or executed here.

```text
python -X utf8 outputs/research/mathematics/checkpoint_collision_fresh_allocation.py verify
```
