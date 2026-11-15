# R10.4b.3/F: dynamic diamond completion contract

**Status: F-D1-F-D4 accepted in the P16-P18 manifest.** The
[34-name core](COLLISION_DYNAMIC_CORE_WORK.md) and
[33-name streaming/fallback component](COLLISION_DYNAMIC_WORK.md) supply
the source proofs; the [accepted manifest](PAPER_SCOPE_P16_P18_WORK.md)
closes the version/result/cost/handoff gate. Next: **R10.4b.4**.
The contracts below are retained as acceptance history.
E4's whole conditional failure bounds,
the eleven paper-errata results and P16's shared-tree route are checked.
The [primary paper](https://tsapps.nist.gov/publication/get_pdf.cfm?pub_id=150629),
section 2, PDF pages 6-7, dynamically matches starting states during its
search. The existing pairwise source does not implement that faster variant.
This is the remaining algorithm-variant obligation inside the already
planned F card, not another acceptance round or an open distribution project.

Reuse the checked [whole bound](COLLISION_PROBABILITY_WORK.md),
[generated diamond/work package](COLLISION_CONSTRUCTION_WORK.md) and exact
interfaces in `CollisionDiamondMerge`, `CollisionDiamondController`,
`CollisionDiamondPaths`, `CollisionRetryDiamond` and
`CollisionReliabilityPublic`. Those receipt-pinned files stay unchanged.
Planned new sources are `CollisionDynamicDiamond` and its exact-name audit;
the checked optimized-source wrapper already admits those names.

| Order | Bounded implementation/proof task | Exact acceptance |
| --- | --- | --- |
| F-D1 | Implement a finite round-robin multi-start probe stream, active-line set, output cache and greedy pairing. Ignore same-line hits and stale cache entries, reject reused parents, and stop hashing matched lines. Generate actual counter blocks in a separate domain; validate the finite field range before using the fast route. | Every retained edge is an actual compression equality with a 16-byte block. Each active source is removed at most once, completed pairs have distinct children and parents, and every consumed probe is counted even if the fast route later rejects. No supplied valid-pairs oracle. |
| F-D2 | Build every dynamic level from the matched lines. Canonicalize saved edges into original source order and recurse on the actual distinct parents. | A returned diamond has the requested depth and the existing `Certified` property, so every admitted leaf has a saved path of that length to the actual root. Prove coverage, half-size levels, all parent/edge counts and bounded termination of the finite schedule. |
| F-D3 | Compose the bounded fast route with the existing pairwise retry fallback, followed by the actual online bridge/reveal. | Prove all returned predictions correct. Show its wrong-or-none event is contained in the checked pairwise solver event for the same leaves and bridge candidates. A rejected or exhausted fast route invokes fallback; it is not a silent success or dropped failure. Transfer the existing whole `2^-128` theorem without an additional numerical-tail hypothesis. |
| F-D4 | Price every fast probe, rejected sweep and executed fallback. Complete the primary version/section/result matrix, errata and native handoff. | Exact finite query/work caps for the implemented schedule, plus an explicit comparison with the paper's intuitive nominal cost. Never label that intuition a proved finite tail or apply its price to fixed pairing. Publish the P16-P18 acceptance only after all required results pass source and exact-name audits. |

Allow **1.5-3 focused hours** for F-D1-D3 and **0.5-1 hour** for F-D4,
within the retained F **2-4-hour** allowance, plus build waits. This is a
provisional planning allowance, not measured remaining time. Reforecast
if an exact required statement exceeds this bounded repair; do not silently
add a new asymptotic matching theorem to an indefinitely open task.

## Engineering guarantee and law boundary

The safe composition must exploit a deterministic implication. If the
dynamic builder rejects, the unchanged fallback is tried. If it returns a
certified diamond, online exhaustion is still exactly failure to bridge
into the same leaf set. When the old fallback would have built a diamond,
both routes use the same occupied leaf targets and fresh bridge list.
When the old fallback would have failed, that event already covers any
failure of the composed route. This gives event containment, not an
assumed desired tail. The old conditional fresh-coordinate laws remain
visible; a separate fast-route distribution law is unnecessary for the
whole engineering guarantee.

This argument must be proved for the actual new builder and solver. A
generic fallback lemma alone does not discharge F-D1-D3. Preserve complete
work on discarded fast attempts, field-range rejection and fallback calls.
The fast route can require distinct input leaves; unsupported input must
fall back rather than weaken the public solver domain.

The paper's dynamic-cost discussion is intuitive and supported by small
experiments. This audit must distinguish that nominal comparison from the
proved conservative finite schedule/cost and final recovery guarantee.
Other application scenarios and elongated/all-layer herding constructions
remain outside the selected core scope unless a source route uses them.

## Evidence and continuation

Use one owned local compiler. Start a thin new closure at 2048 MiB;
larger closures may reuse an unchanged contained-import memory baseline,
with exact hashes and explicit evidence. Keep failures and source/name
audits, then commit coherent verified components promptly. Do not edit
queued sources or restart completed retry/probability mathematics.

After F passes, continue immediately to **R10.4b.4 Wang/Naito**, then
**R10.4b.5 conditional RC4** and the nine-ID manifest. All work remains
pure mathematics; native ports and protocol interpretation are explicit
handoffs. No exhaustive RC4 job or protected-source execution is needed.
