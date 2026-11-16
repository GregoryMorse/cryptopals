# Complete affine-length and fallback mathematics

**R39-R2 is accepted inside R10.4d.1.** The [exact receipt](benchmarks/gcm-affine-completion-proofs.json)
checks **29 literal declarations** in two new source modules and a fresh
standard-axiom query. It reuses the accepted 148-name fixed/optimized
controller and 115-name affine solver by exact hashes. The paper unit and
larger goal remain open; this is not the final combined publication count.

| Component | Names | Checked result |
| --- | ---: | --- |
| `GCM64RetainedEdit` | 12 | The actual optimized recursion retains its last accepted edit. Projection gives the unchanged recovery report, observation count and round count. A successful scan supplies a nonzero, bounded accepted edit; subsequent states and terminal readout preserve it. The actual empty starting state obtains one, including for the zero field word. |
| `GCM65CompleteComposition` | 17 | The actual computed affine solver returns a bounded, unique edit with the Python/C# byte-length target. Basis equations extend by linearity to every field word: all seventeen forced residual coordinates vanish. The source-shaped affine-query/recovery/final-check/selection composition returns a correct field word and a mathematically fresh accepted result in either affine branch. |

## Domain and exact computation

The result quantifies over every 128-bit actual authentication word. Its
public observation functions have two explicit interpretations:

- `Correct`: for every nonzero full-size edit, acceptance is equivalent
  to zero of the actual thirty-two-coordinate linear effect.
- `AffineCorrect`: for every bounded affine edit, acceptance is equivalent
  to zero of the low thirty-two bits of the source word-map difference
  with the fixed length term `blockToField(0x1FFFFC0) * actual`.

Neither interpretation supplies a successful scan, advancing trace,
accepted affine attempt, nonzero secret or a recovery answer. The manual
solver, computed selector, actual first-accepted search, rank progress,
terminal readout and retained edit are derived. Native packet/oracle
interpretation remains an explicit handoff. This proves mathematical
algorithm refinement, not a native AST/compiler theorem or AES-key recovery.

`affine_solved`, `affine_equations`, `affine_unique` and
`affine_byte_target` join the computed affine route to the checked length
and byte loops. `lengthLinear_word` and `residualLinear_word` identify the
actual residual with a linear map. `affine_residual_linear_zero` proves
that map zero from its values on the complete verified bit basis;
`affine_forced_rows` applies it to every field word. The remaining fifteen
tag coordinates are not assumed zero. A unique affine edit does not imply
its authentication query succeeds or provide a nontrivial homogeneous
retry space. The fixed rejection example remains only a fixed example.

The extended optimized recursion performs exactly the same observations
as the prior controller and additionally carries the source's last edit.
`run_report` and `recover_report` prove projection equality. The source
starts with 128 candidates and necessarily performs an active scan;
`recover_valid_edit` proves the final retained edit is nonzero, bounded
and accepted. No successful trace is passed to this theorem.

## Whole result, freshness and finite cap

The challenge-65 composition issues the affine query, recovers the same
word against the full-size baseline, checks the retained fallback edit,
and selects the affine result if accepted, otherwise the fallback. It
performs recovery and the final check in both branches, as in the source.
`selectResult_correct`, `solveAt_correct` and `solve_correct` cover both
branches without an affine-success premise.

The affine result has a different byte length from its partial-block
baseline. The fallback uses a nonzero bounded edit. These are the exact
mathematical freshness conditions in `selected_result_fresh`; interpreting
them as concrete packet changes belongs with the native embedding handoff.

`solve_query_count` includes both observations surrounding recovery:

```text
complete observations = recovery observations + 2 <= 16,646,020.
```

`whole_bad_event_empty` includes no result and every returned invalid or
incorrect result. Its set is empty on the stated observation domain, so
its probability is zero under any distribution supported on that domain.
No calibration, population hypothesis or affine acceptance probability is
needed for this deterministic finite completion route.

## Verification and plan

Both final source checks have zero diagnostics on Lean 4.35.0-rc3. Their
compiler time totals **40.082 seconds**; the fresh 29-name query takes
**18.597 seconds** and depends only on standard axioms. Lean retains
`-M2048`. The justified field-import OS envelope is 6144 MiB; the largest
final measured job commitment is 4233.570 MiB. Earlier failed proof attempts,
including contained memory-limit failures, remain in the exact development
evidence. The final composition avoids expanding the complete recovery
computation inside its generic selection proof. No memory-cap increase
was required. The diagnostic probe source was removed; exact snapshots,
hashes, logs and resource records remain as development evidence.

The initial repair reserve was 0.5-1.25 focused hours in two packets:
retained edit, then affine/fallback composition. Both packets are checked
and the remaining reserve is zero. No acceptance round or work unit was
added. Continue R10.4d.1/F1's field/byte/GHASH and complete polynomial
candidate mapping, then the separate affine paper scope. This accepted
composition cannot close the P37-P39 scope by itself.

```text
python -X utf8 outputs/research/mathematics/checkpoint_gcm_affine_completion.py verify
```
