# Native follow-up to the checked P16-P18 mathematics

This is a handoff from the mathematics-only workstream. The eight
Python/C# Set 7 reference files are inspected and hash-pinned; none was
changed or executed for these proof packages. The mathematical work,
actual source interpretation and final native checks have distinct gates.

| Native location | Required disposition | Checked mathematical evidence |
| --- | --- | --- |
| `Python/Set7/toy_hash.py` and `CSharp/Set7/ToyHash.cs`, cross-state searches | Their returned `2*lastBatch` value omits earlier failed batches and differs from actual first-hit work. Provide a total-work counter that charges every left fill and reached right trial. Preserve or explicitly label any separate final-batch allowance. Return the already-computed common output without an extra hash. | `CollisionCrossController.batches_work_bound`, `doubling_work_bound`; `CollisionSearchSchedule.final_batch_telemetry_can_undercount` checks a 65-call/64-reported abstract example. This is not a claimed observed AES fixture failure. |
| Challenge 52 result/reporting | Keep the useful F-construction counter with its documented scope. Add or clearly distinguish complete work if reporting all scoring and verification. Keep both reference and manual routes. | `CollisionCascadeController.complete_program_work`, `CollisionCascadePublic.source_complete_work`; actual ordered materialization and all earlier G-scoring passes are checked. |
| Challenge 53 result/reporting | Include target preprocessing and final digest checks in any total counter, as well as the corrected stage/bridge search counts. | `CollisionExpandablePublic.complete_work_bound`, `manual_complete_work`; manual cap `262144*k + 4*2^k + 65537`. |
| Challenge 53 solver admission | Preserve one-level `BuildExpandable`. For second-preimage `Solve`/`SolveManual`, reject level 1 or change target/index policy so it is viable. Validate before target allocation. | `CollisionExpandablePublic.one_level_always_exhausts`, `manual_one_level_exhausts`: the required target index would satisfy `1 < i < 2`. This is a repository parameter limitation, not a Cryptopals/paper erratum. |
| Challenge 54 construction and reliability | Keep duplicate-parent rejection as a named event. A completion/amplification design must count it, even when every cross-image search intersects. Do not infer a success guarantee from cross-search completion alone. | `CollisionDiamondMerge.merge_sound`, `CollisionDiamondFailure.parent_flag_matches`, `CollisionHerdingPublic.constant_map_duplicate_parent`. The counterexample is an abstract finite map, not an observed AES run. R10.4b.3 owns the complete event/law contract. |
| Challenge 54 result/reporting | Include commitment padding, prefix hashing and final padded-digest verification in total primitive work. Saved edge reads do not rehash their blocks. | `CollisionHerdingPublic.source_complete_work`: offline plus online at most `262144*(2^d-1) + 65536 + 2*P + d + 4` on the guarded manual source domain. The proof retains work on unsuccessful diamond construction too. |
| All three constructions' storage reporting | Distinguish materialized byte payload, state records/references, dense edge/cache/bitmap cells and sparse entries. State the lifetime model if claiming a peak. Preserve the reference dictionary route alongside the dense manual route. | `CollisionConstructionStorage` proves actual generated payload counts and logical slot arithmetic; `source_dense_storage`, `source_sparse_storage` and bounded unique physical keys connect the diamond layout. These are not runtime heap-RAM or GC proofs. |

Native verification should compare Python/C#, reference/manual witnesses
and the scope of each reported metric. Run only the isolated permitted
routes when that workstream is authorized. Do not import the protected
challenge-57 drafts or use a global challenge runner. A changed native
route requires new evidence; the old hash-matched receipts cannot certify
modified bytes.

The manual proof route models physical state indices, source counter-byte
loops, dictionary/array read/write semantics, candidate order and guard
branches algorithmically. It does not claim literal AST, compiler or
runtime verification. Bounded counter images have no inferred IID law;
all required stage/bridge/fresh-parent laws and wrong-or-none budgets
remain explicit in the subsequent mathematical acceptance.
