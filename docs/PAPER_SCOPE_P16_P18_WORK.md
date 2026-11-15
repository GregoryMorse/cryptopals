# P16-P18 required-result acceptance worksheet

**Status: partial; R10.4b.3/F remains open.** This worksheet records checked
mathematics and the exact remaining variant. It is not the final accepted
`paper-scope-p16-p18.json` manifest.

| Paper/subset | Existing exact checked evidence | Remaining acceptance |
| --- | --- | --- |
| P16, section 3: generated binary chain, distinct equal-length messages and padded hashes | `CollisionJouxController`, `CollisionByteMessages`, `CollisionJouxPrefixes`; the 267-name construction receipt | Carry exact domain/field and source pins into the final manifest. |
| P16, section 4.1: concatenated collision, original full-message route | `CollisionCascadeController`, `CollisionCascadePublic`; construction receipt | Preserve this route and its actual complete cost. |
| P16, section 4.1: shared-prefix scoring and cached values | `CollisionCascadeTree.evaluate_values`, `score_values`, `scan_sound`, `run_total`, `returned_combined_collision`, `whole_failure_impossible`; 22-name tree receipt | Mathematical route checked; native alternate route and equivalence tests are a separate handoff. |
| P16, complete query accounting | `evaluate_work`, `source_score_work`, `total_cost_exact`, `complete_query_bound`, `final_verification_calls` | Keep conservative deterministic caps separate from model-dependent birthday expectations. |
| P17, sections 3.2 and 4.2: generated stages, all selectable lengths, occupied target bridge and suffix | `CollisionRetryExpandable`, `CollisionBridgeProbability`, `CollisionReliabilityPublic.expandable_run_correct` | Preserve processed-block indexing, ordinary padding, level-1 exception and finite admission. |
| P17, complete failure probability | `expandable_failure_count`, `expandable_failure_probability`; 32-name whole-event receipt | Explicit conditional fresh-coordinate laws remain premises; no concrete AES output-law claim. |
| P17, printed indexing defects | Eleven-name `CollisionPaperErrata` receipt and visually checked author PDF | Confirmed P17-E1/P17-E2 in `HASH_CONSTRUCTION_ERRATA.md`; intended one-based repair is labelled interpretation. |
| P18, sections 2 and 3: pairwise diamond, commit-first root, prefix bridge and saved path | Construction receipt, actual-request receipt and `CollisionReliabilityPublic.herding_run_correct` | Keep complete offline/online cost and source fresh-input properties. |
| P18, complete failure probability | `herding_failure_count`, `herding_failure_probability`; whole-event receipt | Includes retry, duplicate-parent rejection, bridge exhaustion and every final guard under explicit laws. |
| P18, section 2: dynamic matching variant and supported costs | **OPEN: F-D1-F-D4**, `COLLISION_DYNAMIC_DIAMOND_PLAN.md` | Actual bounded multi-start matching, certified levels, safe fallback composition, complete work and exact final scope acceptance. |

## Primary versions and scope decisions

- [P16 publisher PDF](https://link.springer.com/content/pdf/10.1007/978-3-540-28628-8_19.pdf):
  CRYPTO 2004, printed pages 306-316. Required here: sections 3 and 4.1.
  Other named hash designs and multi-hash preimage extensions are context.
  The shared-tree optimization is covered rather than assigning its price
  to the original independent full-message route.
- [P17 author PDF](https://www.schneier.com/wp-content/uploads/2016/02/paper-preimages.pdf):
  reviewed 17-page version, exact hash and inspected pages retained in the
  errata evidence. Required here: generic expandable construction and
  equal-length second preimages, sections 3.2 and 4.2. Fixed-point and
  restricted-message variants are context for the current source routes.
- [P18 NIST PDF](https://tsapps.nist.gov/publication/get_pdf.cfm?pub_id=150629):
  reviewed 18-page text. Required here: basic diamond/path, dynamic
  construction, commitment, leaf bridge, padding and precomputation/online
  tradeoff in sections 2-3.1. Application scenarios and elongated/all-layer
  variants are context. The dynamic variant is still required and open;
  the challenge's fixed-pair construction does not discharge it.

The official challenges specify [52's combined-hash collision and counts](https://cryptopals.com/sets/7/challenges/52),
[53's descending-weight construction and equal target length](https://cryptopals.com/sets/7/challenges/53)
and [54's fixed-pair diamond and delayed prefix](https://cryptopals.com/sets/7/challenges/54).
The selected paper scope includes the relevant faster variants above as
well as these baseline routes. No full-paper verification claim is made.

## Receipts and final handoff

Reuse exact pins in the construction, composition, fresh-allocation,
actual-request, whole-probability, paper-errata and shared-tree receipts.
The final manifest must give one result row per required subset, exact
names, source/receipt hashes, domain, law, quantitative cap and erratum.
There are no uncounted calibration or no-result events.

Native follow-up includes source-scoped 23-attempt retries, derived bridge
budgets, actual-prefix exclusion, corrected admission and complete work
fields. The shared-tree route must be added alongside the original route
and cross-checked in both languages. The dynamic route gets the same
treatment after its mathematics is checked. Existing Python/C# changes or
whole native recovery guarantees are not claimed by these Lean receipts.
