# Complete computed finite controller for the sixteen-forced-bit route

This component belongs to **R39-R1.3**, inside R10.4d.1/F1. It proves the
complete fixed sixteen-forced-bit mathematical route. The optimized
variable-width window and its selection/readout composition remain required
before the broader controller repair and paper scope can close. The
41-name receipt is `benchmarks/gcm-finite-core-proofs.json`.

| Source | New exact statements | Result |
| --- | ---: | --- |
| `GCM64CandidateBasis` | 10 | Identify the field's polynomial-bit basis with packed integers. Extract independent candidate words and their complete span from actual manual elimination; their count equals kernel dimension and is at most 128. No candidate basis or rank certificate is supplied. |
| `GCM64ControllerRows` | 9 | Assemble the actual new packed rows by XORing selected column maps. Prove their exact field-linear effect, the appended kernel and strict decrease after recomputing manual candidates. |
| `GCM64TerminalReadout` | 9 | Search the 128 public single-bit probes with literal bounded recursion. Prove one separates every nonzero candidate, then discharge zero- and one-dimensional readout with zero or one observation, including a true zero word. |
| `GCM64FiniteController` | 13 | Relate public Boolean observations to the checked first-accepted scan, execute actual row-list updates, prove the decreasing driver and whole-run recovery, and derive both finite caps and the empty wrong-or-no-result event. |

The driver receives only a Boolean observation function. It does not read
the true word to generate candidates, choose a stopping index or select a
probe. The hypothesis `Correct` states the meaning of each nonzero queried
edit: acceptance is equivalent to a zero thirty-two-bit linear effect on
the actual field word. Native packet/oracle interpretation remains separate.
It is not an assumed successful scan, rank trace or candidate-state history.

Starting with no key equations, the source-computed candidate dimension is
at most 128. Every active scan strictly lowers it and preserves the true
word. At most **127 scans** occur, each with at most **131,071 observations**;
the terminal branch uses at most one. Thus the full fixed-route bound is
`127 * 131071 + 1 = 16,646,018` observations. The actual per-scan counts are
carried in the returned report. Full-rank/zero readout needs no final query.

On the stated observation domain, the whole wrong-or-no-result set is
empty for every 128-bit actual word. This is stronger than a nonzero failure
allowance on that domain. It does not assert a population law, validate a
native oracle implementation or count this component as the final combined
publication. The published combined baseline stays 8,691.

All four final source checks have zero diagnostics. Lean uses `-M2048`;
the field import closure uses the already evidenced 6144 MiB OS envelope.
The literal-name query records standard axioms, including empty reports.
Failed development sources, logs, exact hashes, timings and memory records
are retained separately. The six protected delegated drafts were hash-checked
only and were not imported, edited, executed or staged.

## Remaining exact composition

The native optimized selector may accept a window of width
`32 - forced + 1`, with `forced` between 16 and 31, before using the
sixteen-bit fallback. Its local preparation spends no Boolean observations.
Its actual finite Gray scan, validated signature independence and appended
suffix equations still need the corresponding mathematical composition.
In particular, the fixed-width-seventeen theorem alone does not prove every
smaller window's first accepted result or readout. This is the next action
inside R39-R1.3; the complete repair and paper unit remain open.

Do not modify this accepted core proof map or overwrite its audit source
and evidence while constructing that next composition. Use its exact source
and receipt pins as inputs.

```text
python -X utf8 outputs/research/mathematics/checkpoint_gcm_finite_core.py verify
```
