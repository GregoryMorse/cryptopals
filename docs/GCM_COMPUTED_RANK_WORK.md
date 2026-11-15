# Counted first-accepted scan and strict equation-rank progress

This is **R39-R1.2**, following the checked
[computed-kernel/window packet](GCM_COMPUTED_WINDOW_WORK.md). It closes the
per-step mathematical search and rank refinement. The complete driver,
computed next candidate basis, terminal readout and total whole-run cap
remain R39-R1.3. No parent paper scope or whole challenge closes here.

| Source | New exact names | Mathematical result |
| --- | ---: | --- |
| `FiniteFirstAccepted` | 9 | Literal bounded recursion returns the first accepted index, proves all preceding rejections, and counts the exact performed tests. None means every allowed index was rejected and consumes the full budget; a witness rules exhaustion out. |
| `GCM64ComputedScan` | 8 | Every positive index of the actual computed window has nonzero public signature. The first accepted index exists, is informative, and equals the actual query count, at most 131,071. Its packed signature exposes a concrete candidate/tag-coordinate effect. |
| `GCM64RankRefinement` | 18 | The selected vectors come from the actual computed kernel. Their accumulated edits annihilate all forced rows; linearity extends that fact to the retained true field word. Accepted remaining bits therefore imply all 32 equations are correct. Appending them preserves the true vector and strictly increases the original equation rank. |

The search function consumes one Boolean observation at each successive
index and carries the actual query count in its return value. There is no
supplied stopping index, successful scan or per-step rank trace. The
positive-index signature theorem matters: an existential good index alone
would not prove that an earlier accepted result was informative.

The generic rank proof works over any field and finite-dimensional input
space. An extra map detecting a vector in the old kernel makes the combined
kernel a proper subspace. Rank-nullity then proves a strict rank increase.
The binary-field specialization supplies that detecting vector from the
actual first accepted tweak, rather than assuming new independent rows.

The domain remains explicit: independent candidate field words of dimension
at least two, all retained by the old equations, and the true field word
in their span. The observation is the actual remaining-bit packed map.
The source derives the forced half and full 32-bit zero effect, including
the zero true word. It does not assume a population distribution or that
every successful tag supplies sixteen new independent equations.

All three final source checks have zero diagnostics. The generic counted
scan uses only Std and the built-in arithmetic tactic and fits the
2048 MiB OS budget. The field composition retains the evidenced 6144 MiB
OS envelope; all Lean internal caps remain `-M2048`. Exact literal-name
and standard-axiom evidence is recorded in the
[35-name receipt](benchmarks/gcm-computed-rank-proofs.json).

R39-R1.3 must now construct the actual successive candidate states from the
manual equation solver, compose the complete finite driver, discharge the
zero/one-dimensional terminal branches and derive the whole-run query cap.
The correct per-step theorem is not silently substituted for that result.

```text
python -X utf8 outputs/research/mathematics/checkpoint_gcm_computed_rank.py verify
```
