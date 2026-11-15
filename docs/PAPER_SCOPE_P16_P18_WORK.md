# Accepted P16-P18 mathematical scope

**R10.4b.3 passes** in the [result manifest](benchmarks/paper-scope-p16-p18.json).
The joined query checks **597 exact names in 50 root modules**, including
33 streaming/fallback/budget and 34 dynamic-core results. Earlier source
checks are reused by exact hash. This is not R11's fresh combined build;
published baseline remains 8,691.

| Paper and required subset | Checked mathematics | Boundary |
| --- | --- | --- |
| P16 sections 3 and 4.1 | Generated binary chain, distinct equal-length bytes, ordinary padding, concatenated collision, independent and shared-prefix scoring, complete query/payload costs and deterministic admitted-domain completion. | Birthday expectations do not establish a fixed truncated-AES tail. |
| P17 sections 3.2 and 4.2 | Generated stages, all selectable lengths, manual selector, target cache, occupied-target bridge, corrected suffix indices, distinct equal-length padded collision, retry/work/storage and conditional whole failure. | Current second-preimage theorem admits 2<=k<=12; k=1 always exhausts. Concrete sampling laws remain premises. |
| P18 sections 2-3.1 | Fixed-pair and dynamic matching, distinct parents, saved paths, commit-first root, later-prefix reveal, full correctness, streaming/fallback, manual root budgets, complete finite queries and conditional whole failure. | The intuitive nominal matching cost is distinguished from attempted-query caps. Completion within one quantum is not asserted. |

P16: [CRYPTO 2004 publisher PDF](https://link.springer.com/content/pdf/10.1007/978-3-540-28628-8_19.pdf),
printed pages 306-316, sections 3 and 4.1. Other named hash designs and
multi-hash preimage extensions are contextual. Both adopted scoring
variants are covered with their own prices.

P17: [17-page author PDF](https://www.schneier.com/wp-content/uploads/2016/02/paper-preimages.pdf),
sections 3.2 and 4.2. Reviewed bytes/page references/visual evidence are
pinned by the [errata receipt](benchmarks/collision-paper-errata-source-checkpoint.json).
Fixed-point and restricted-message variants are contextual for the adopted
routes. [P17-E1/P17-E2](HASH_CONSTRUCTION_ERRATA.md) are confirmed indexing
defects. The intended one-based repair is explicitly an interpretation.

P18: [18-page NIST PDF](https://tsapps.nist.gov/publication/get_pdf.cfm?pub_id=150629),
sections 2-3.1. Application scenarios and elongated/all-layer constructions
are contextual. The dynamic cost discussion is intuitive and supported by
small experiments. The source proves actual continued matching plus safe
fallback, rather than completion within a short nominal search. Duplicate
parent rejection is counted; the paper's small expected contribution is a
qualification, not a confirmed error.

Official scopes: [52 combined collision/counts](https://cryptopals.com/sets/7/challenges/52),
[53 descending weights/equal length](https://cryptopals.com/sets/7/challenges/53),
[54 fixed-pair diamond/later prefix](https://cryptopals.com/sets/7/challenges/54).
Baseline and relevant faster variants are included. No full-paper claim.

Wrong-or-none includes exhaustion and final guards. Explicit conditional
fresh-coordinate laws give offline allocation 1023*2^-138 plus online
2^-138, hence 2^-128, without independence between these two events.
Dynamic/fallback failure is pointwise contained in baseline failure. No
concrete AES law or new numerical fast-tail hypothesis is inferred.

The [native handoff](COLLISION_PROBABILITY_NATIVE_HANDOFF.md) records retries,
counters, budgets, admission fixes, both scoring routes, the dynamic port
and complete work. Those delegated changes, A6e.2 and the whole goal remain
open. Next: **R10.4b.4 Wang/Naito**.

```text
python -X utf8 outputs/research/mathematics/checkpoint_paper_scope_p16_p18.py verify
```
