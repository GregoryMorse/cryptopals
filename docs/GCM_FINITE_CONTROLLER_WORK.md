# Complete computed controller, optimized windows and finite recovery

This is the complete **R39-R1** mathematical repair inside R10.4d.1/F1.
It joins the actual computed window, first-accepted scan, recomputed
candidate states, optimized selector, suffix equations and terminal readout.
The paper-scope unit and broader goal remain open.

The [exact receipt](benchmarks/gcm-finite-controller-proofs.json) joins
**148 literal names**. The last **65 statements in three modules** complete
the optimized route; the preceding 7 + 35 + 41 checked statements are reused
by their exact source/evidence hashes. This is a repair-specific source/name
composition, not the final fresh combined publication. Baseline stays 8,691.

| Package | Exact names | Completed result |
| --- | ---: | --- |
| Computed kernel/window | 7 | Derive the actual forced-row kernel and returned seventeen-vector window from manual elimination, without a supplied kernel certificate. |
| Counted scan and rank refinement | 35 | Derive the first accepted informative result, preserve the true vector and prove strict rank progress without a successful trace premise. |
| Canonical complete driver | 41 | Recompute actual candidate bases and new packed rows, prove zero/one-dimensional readout and full fixed-route recovery with finite caps. |
| `GCM64VariableWindow` | 16 | Cover every short window width using the checked running-XOR implementation, prove actual short-window access/recurrence, and derive the first accepted informative result and exact query count. |
| `GCM64OptimizedSelection` | 22 | Derive signature independence from actual manual computed rank. Generate windows from the computed kernel with the highest-pivot selector; derive the complete sixteen-forced-bit fallback from the checked rank theory. |
| `GCM64OptimizedController` | 27 | Prove forced/suffix meaning, strict progress of the public rank filter, suffix/full-kernel equivalence, source-shaped canonicalization, the actual preferred profile and full optimized-driver recovery/readout/budget. |

## Actual algorithm and domain

The optimized profile has `16 <= forced <= 31`. It chooses
`32 - forced + 1` directions, between 2 and 17. The profile formula
`min(31, 2176 / candidateCount - 1)` has its bounds proved from the actual
computed candidate count, which is at most 128. No field word, successful
stopping index, candidate basis or advancing rank trace is supplied.

Public window validation checks actual size and bounds, every forced-row
manual dot parity, and actual signature rank computed by elimination.
The highest-pivot producer retains the original labelled kernel directions.
The sixteen-forced-bit fallback is derived from the existing universal
rank result; its validity is not assumed. Selection and validation take no
Boolean observation callback.

The scan uses the actual bounded first-accepted search, running Gray XOR
accumulator and public rank filter. The proof covers the first accepted
result, including any earlier accepted result before an existential witness.
Every positive queried selection is informative, so the public rank filter
passes without additional Boolean observations. Appending only the suffix
rows has the same retained kernel as appending every output row. Actual
highest-pivot canonicalization preserves that kernel and its dimension.

The driver receives only a Boolean observation function. `Correct` states
its interpretation on nonzero edits: acceptance is equivalent to zero of
the actual thirty-two-bit linear effect. All candidate generation, forced
constraints, progress, finite completion and readout are derived; native
packet/oracle interpretation remains an explicit boundary. This is not a
population or successful-run hypothesis.

## Whole result, query cap and failure event

For every 128-bit actual word and correct observation function, the full
optimized driver returns exactly that word. This includes the true zero
word, initially terminal states and final dimensions zero and one. The final
nonzero candidate is distinguished from zero with a computed finite public
probe and at most one Boolean observation.

At most **127 active rounds** occur, and every actual scan uses at most
**131,071 observations**. The report carries the performed counts, including
the terminal probe. Therefore

```text
total observations <= 127 * 131071 + 1 = 16,646,018.
```

The whole wrong-or-no-result set is empty on this stated domain. Thus it has
zero probability under any distribution supported on correct observations;
no RC4-style population hypothesis, statistical calibration or repetition
law is introduced. The independent challenge-65 affine extension and its
additional calls remain part of the following paper-scope review.

## Verification and remaining boundary

All three final source checks have zero diagnostics on Lean 4.35.0-rc3.
The fresh joined query checks all 148 exact names with standard axioms only.
Lean uses `-M2048`; the existing field import closure has a justified
6144 MiB OS envelope, with timings, actual peaks and failed development
records retained in the receipt. Earlier accepted helpers, audits and proof
maps are unchanged. The six protected delegated drafts remain untouched.

R39-R1 closes only this required mathematical controller repair. Continue
R10.4d.1/F1 with the exact field/byte/GHASH conventions, mask cancellation,
complete polynomial candidates and separate affine-extension scope. No
whole native challenge, six-paper acceptance or global goal closes here.

```text
python -X utf8 outputs/research/mathematics/checkpoint_gcm_finite_controller.py verify
```
