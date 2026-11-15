# Complete MD4 D5 schedules and the C5 entry point

The [90-name component receipt](benchmarks/md4-d5-work-source-checkpoint.json)
proves complete source-result refinement and forward/inverse word-step
prices for the special D5 bit-18 branch, all four high-bit iterations,
and the entire initial pipeline through D5. This advances W3.b; C5/B5/late
preparation and the independent verifier remain open.

| Stage | Forward cap | Inverse cap | Coverage |
| --- | ---: | ---: | --- |
| Special bit-18 branch | 218 | 0 | Skip, selector rejection, signed edit and every post/replay rejection. |
| Four high-bit iterations | 384 | 16 | All four skip/repair branches, target reads and four-word restorations. |
| Complete initial pipeline through D5 | 1632 | 60 | All sixteen initial writes, all A5/D5 branches and the exact C5-entry result. |

For every initial block, `MD4BeforeC5Work55.result` and
`MD4BeforeC5Work55.result_and_prices` prove the reported routine equals the
original source at the C5 entry point, returns a prepared block, and has
the two complete price bounds. Unit-priced
forward/inverse steps total at most **1692**. No random-input, successful
guard, independent-trial or cached-state assumption is used.

## Exact accounting

Second-round prefixes cost 16 plus their step count. The special bit-18
test reads two prefixes, costing 35 forward steps. Its three selector
checks cost at most eight. The signed m1/m4/m5 correction costs six:
two for the signed first-round word and two for each compensation.

The replay predicate recomputes that six-step correction for each of four
original-prefix comparisons. Those comparisons cost at most 60 together.
The complete post-check additionally includes the two d1 reads, a5
equality, d5 bit-change test and final bit-18 target test: at most 169.
Thus the full special branch costs at most `35+8+6+169=218`, including
paths returning no candidate.

For each high bit, its target test costs 35. The signed m4 edit reads a
five-step prefix; restoring m5-m8 costs at most 56 forward/four inverse
steps, hence 61/four for the complete edit. All four iterations together
cost at most 384 forward/16 inverse steps.

The checked first-round/A5 component contributes at most 1030/44.
Optional mapping charges the high loop only when the special branch
returns a block. Generic composition gives the complete 1632/60 bound
and preserves the original `MD4HostEarlyProgram55.beforeC5` result.
The existing source theorem supplies its successful return for every
initial block; no desired price or successful-guard premise is assumed.

## Proof interfaces and scope

`MD4BooleanWork55` proves short-circuit conjunction work is bounded by
the full eager schedule, plus exact guarded and skip/edit result laws.
`MD4OptionWork55` proves value/cost composition through optional results.
All predicate checks retain both directions of their truth equivalence;
the final routine's source-result equality is exact. This avoids expanding
concrete word circuits while comparing different decidability expressions.
Failed memory/diagnostic checks are retained separately from accepted work.

These prices count actual source-shaped `roundStep`, forward-word and
inverse-word evaluations, including repeated uncached prefix work.
Bit/byte/array/control operations are separate units. No compiled CPU
bound, native caching claim or average three-hash claim follows.

Six new source modules pass with zero diagnostics. Their 87 unchanged
prerequisites are reused by exact hash. All 90 literal-name outputs pass
the standard-axiom query, including empty-axiom results. Source compiler
time totals 40.194 seconds; the query takes 8.935 seconds and peaks at
2269.996 MiB. Generic Boolean/optional composition uses 2048 MiB OS caps;
the concrete modules/query use 3072 MiB by retained unchanged-import
baseline reuse. The Lean internal cap stays 2048 MiB.

The new names are disjoint from the preceding 2397-name MD4 receipt union,
yielding a 2487-name union, not a fresh combined query or final R11 build.
Published baseline remains 8691. Native solutions did not run or change;
all protected draft hashes match. No parent unit or acceptance round closes.

```text
python -X utf8 outputs/research/mathematics/checkpoint_md4_d5_work.py verify
```
