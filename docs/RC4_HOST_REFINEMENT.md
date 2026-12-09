# Challenge 56: host collection, certified release and total failure

**Current status index, 2026-12-09:** [Closure ledger](CURRENT_STATUS.md). Challenge 56 is accepted under explicit `H_RC4` and stated fresh-key laws. The independent empirical false-certification event excludes validation rejection; the unconditional RC4 population inequality is not a proved theorem. Parallel configuration still needs release validation.

Status, 2026-10-24: rows 09–10 are **closed under the accepted explicit
`H_RC4` hypothesis and agreed mathematical/algorithmic scope**. The three
new source models [compile at 2 GiB](benchmarks/rc4-host56-local-sources.json),
and all 21 endpoints pass a
[direct standard-axiom audit at 2 GiB](benchmarks/rc4-host56-direct-audit.json).
Current operational-cache replays and 55 focused Python tests pass.

The [clean source baseline](benchmarks/rc4-host56-clean-build.json) compiled
all 222 local modules, passed 4,009 Lake freshness jobs and checked
[102 exact axiom endpoints](benchmarks/rc4-host56-proofs.json). The
[local receipt verification](benchmarks/rc4-host56-local-verification.json)
checks hashes, exact names and every axiom dependency. All 222 current
Lean definition/proof bodies
[match that baseline](benchmarks/rc4-host56-source-body-identity.json):
190 files are byte-identical and 32 differ only in imports. The RC4 host
model files match exactly; the dated host receipt pins all 140 compilation
inputs of its tested harness. Later work on other challenges can change
those unrelated inputs; the final release gate refreshes host receipts.

The remote baseline used a 6 GiB compiler ceiling and at most 32 compilers;
this does not replace the separate local 2 GiB results. The later
import/scheduling configuration has local source checks and structural
tests, but has **not** passed a complete fresh build. That configuration
validation remains in repository release row 39.4. Neither this closure
nor the baseline receipt claims a green repository-wide generated audit.

## Exact contract

For any thirty-byte cookie, the proof route uses sixteen alignments of
1,016,985,400 queries. One fresh sixteen-byte key serves both sampled bytes
within a query; independence between z16 and z32 or between rival scores
is unnecessary. The separate operational calibration uses at least
53,687,091,200 fresh keys, independent of the attack.

`RC4HostResult56.conditional_finish_failure_130_tripled` proves that the
whole-cookie result differs from `some cookie` with probability at most
`3*2^-130`, under independent uniform-key sampling and the explicitly passed
`RC4ScoreMomentTotal.H_RC4` hypothesis. This event includes calibration
rejection, a wrong byte and no released cookie. Its public corollary
`conditional_finish_failure_128` gives the required `2^-128` bound.

| Failure event | Bound under `H_RC4` and the sampling model |
|---|---:|
| Operational calibration rejects | `2^-130` |
| Some selected cookie byte is wrong or lacks its required margin | `2^-129` |
| Either event | `3*2^-130 < 2^-128` |

The separate empirical validation has false-certification probability at
most `2^-130`. Its rejection event is not part of the operational recovery
experiment and is not silently assigned that bound.

`H_RC4` remains the exact population first/second-moment premise described
in [the moment audit](RC4_SCORE_MOMENTS.md). A cached observation is not a
deductive proof of it. The paper's sampled table fixes weights; its
observable numerical guard is proved separately from any population claim.

## Source/proof map

| Host operation | Lean correspondence |
|---|---|
| Manual RC4 KSA/PRGA and known-prefix observations | `RC4Core`, `RC4MomentCalibrationHost` |
| Sixteen prefix alignments and the shared-key z16/z32 observations | `RC4SampleHist.prefix_places_cookie`, `RC4ReferenceAlignment` |
| Histogram increment loops and checkpoint continuation | `RC4ReferenceHistogramLoop.tally_eq_histogram`, `tally_resume`, `tally_ciphertext_eq_alignment` |
| Manual exponentiation and eight-term integer weights | `RC4ReferencePowerLoop`, `RC4ReferenceIntegerModel.host_weight_eq_model` |
| Explicit score and first-maximum folds | `RC4HostMargin56.loop_score_eq_model`, `manual_winner_eq_model` |
| Runner-up maximum initialized from an actual rival, including negative scores | `runner_up_lt_iff`, `manual_margin_eq_model` |
| Strict integer margin comparison | `margin_guard_iff_certificate` |
| Actual fixed-table totals, bin limits, unique modes and XOR distances | `RC4FixedTableGuard56.fixed_table_host_guard` |
| Fresh calibration's shift/range/moment/budget decision | `RC4MomentCalibrationDecision.qualified_iff_model` |
| All thirty bytes and their margins before release | `RC4HostResult56.recover_eq_correct_iff`, `recover_failure_iff` |
| Calibration rejection or failed whole-cookie release | `finish_failure_iff`, `conditional_finish_failure_128` |

Both hosts retain the concise integer scorer and now provide
`reference_integer_likelihood_margin_manual` /
`ReferenceIntegerLikelihoodMarginManual`. The long-run checkpoint runners
use the explicit folds, and C# computes each candidate and margin in one
pass. The first candidate wins ties. The runner-up starts from another
candidate's score, since zero would be incorrect for negative scores.

The minimum operational experiment needs exactly 69,958,857,600 physical
queries, including calibration. `minimum_query_budget` and
`minimum_query_counter_safe` prove this total and its signed-64-bit fit.
The individual histograms are bounded by their sample counts. The saved
experiment completed those configured budgets. The model assumes its
specified draws complete; OS, file-integrity and machine-resource behavior
are separate from the entropy and population laws.

This is algorithmic correspondence between explicit host loops and Lean
definitions. It does not verify literal Python/C# syntax trees, compilers,
the operating system or physical randomness.

## Replaying the completed experiment

The [operational cache](../data/rc4_qualified_56/README.md) preserves the
complete calibration and attack histograms and their bound result files.
The separate [empirical cache](../data/rc4_empirical_2p39/README.md) preserves
the predeclared hypothesis test. Ordinary checks use both cached receipts:

```console
python scripts/cache_rc4_empirical.py
python scripts/cache_rc4_qualified.py
python scripts/check_rc4_host_routes.py
python scripts/check_rc4_moment_proofs.py --host --refresh --memory-mib 2048
```

The host checker compares 44 exact manual/reference scoring cases in both
languages, then runs the actual Python and C# checkpoint runners on the
completed operational histogram. Both release the same thirty-byte cookie.
A synthetic uniform-histogram checkpoint reaches the qualified
missing-margin branch and releases nothing. All four replays make zero
new queries and preserve their checkpoint hashes. The synthetic control
tests decisions, not the population hypothesis.

The focused proof checker derives the complete local dependency closure
and preserves its library options, memory caps and `needs` entries in a
separate generated configuration. This avoids the full repository's
thousands of unrelated registrations during each metadata probe. It still
requires a fresh Lake build and exact axiom audit. The full repository-wide
generated audit remains its separate release gate.

For the large Linux host, `prepare_rc4_host_remote.py` produces a
source-only closure and a separately hashed parallel configuration.
Independent L1 chunks import their arithmetic core directly; their
collector explicitly imports every chunk. The ordinary local Lake
configuration retains the former conservative sequence through `needs`.
The remote configuration relaxes only declared numerical-certificate
scheduling edges and builds every closure module explicitly, including
the boundary audit. Source imports, compiler options, roots, globs and
other requirements remain intact. A 32-slot compiler wrapper bounds
concurrency. These scheduling changes do not change any numerical proof
body, theorem statement or population hypothesis.
