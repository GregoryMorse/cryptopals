# Counter encoding and collision-cache correspondence

R10.4b.1 is checked in the [47-name receipt](benchmarks/collision-representation-source-checkpoint.json).
This completes one work unit within R10.4b; P16-P18 and the acceptance
round remain open. It extends the [51-name search and cost package](COLLISION_SEARCH_WORK.md)
without changing those accepted sources.

| Module | Checked names | Mathematical contract |
| --- | ---: | --- |
| [CollisionCounterEncoding](../lean/CollisionCounterEncoding.lean) | 16 | The backward byte-writing loop has fixed width, decodes its bounded counter and is injective. The domain byte plus 15 counter bytes forms valid distinct 16-byte candidates; the finite-output pigeonhole theorem applies to these actual inputs. |
| [CollisionCacheRepresentation](../lean/CollisionCacheRepresentation.lean) | 15 | Keep-first table construction agrees with history lookup. One-byte and two-byte indices are injective and bounded; indexed same-state and cross-state searches agree with the checked history model. |
| [CollisionSourceSearch](../lean/CollisionSourceSearch.lean) | 16 | Indexed search soundness, exact exhaustion and call caps compose with the counter encoding. One-byte and two-byte output searches finish within 257 and 65,537 evaluations. The source-shaped step returns its already-computed common output, avoiding an uncounted recompression. |

All three sources compile with zero diagnostics. The fresh literal-name
query checks all 47 names with only the standard axioms `propext`,
`Classical.choice` and `Quot.sound`; some results have no axiom dependencies.
Source compiler time totals **22.597 seconds**, and the query takes
**5.034 seconds**. Exact source hashes and ten unchanged project
prerequisites are pinned. Each module and the query retains its actual
2048 MiB OS-budget failure before a successful 3072 MiB retry. Successful
peaks range from 2137.074 to 2208.730 MiB; Lean's internal cap remains
2048 MiB. These are measured compiler times and memory, not elapsed
development estimates.

This proves algorithmic correspondence, not literal native AST/runtime
verification. No Python/C# challenge ran or changed. All six protected
hashes match. The fixed-width proof requires the counter to fit its
120-bit field; the one-byte and two-byte corollaries meet that condition.

The next work unit is **R10.4b.2**: couple the actual construction controllers
to complete work/storage reports, counting all retries, preprocessing,
materialization and verification. R10.4b.3 must then accept P16-P18 with
their precise completion domains and every rejection/exhaustion event.
An intersection between two arbitrary finite compression images is not
guaranteed. No independent uniform sampling law is inferred from the
deterministic counter encoding. Native telemetry repairs remain an exact
handoff; they do not replace these mathematical obligations.

```text
python -X utf8 outputs/research/mathematics/checkpoint_collision_representation.py verify
```

No acceptance round or hour allowance is retired at this component exit.
The full goal, A6e.2 and the final combined publication remain open; the
published combined baseline is still 8,691.
