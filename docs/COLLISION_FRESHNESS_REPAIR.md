# Fresh bridge inputs after an arbitrary prefix

This is a pending mathematical obligation inside **R10.4b.3/E4**. It does
not invalidate the checked finite counts, local retry controller or
constructor correctness results; it prevents an unjustified instantiation
of their conditional fresh-output law.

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

The allocation count N remains `ceil(S/m)*138`. This repair concerns the
inputs supplying those N samples, so its deterministic completeness adds
no probabilistic failure term.

## Schedule and acceptance

Execute **E4a: fresh allocation**, then **E4b: request/process refinement**,
then **E4c: reachable-hazard discharge and whole wrong-or-none bound**.
These are internal checkpoints in E4, not new acceptance rounds or work
units. Reserve an additional **0.5-1.5 focused hours plus build waits** for
the allocator/field-room repair, on top of the retained 1.5-3-hour process
connection allowance. E4 therefore has a provisional 2-4.5-hour envelope.

The whole conditional challenge guarantee remains open until the repair,
process correspondence and final composition pass. Existing Python/C#
sources were inspected only through the earlier pinned interface evidence;
they have not been changed or executed here.
