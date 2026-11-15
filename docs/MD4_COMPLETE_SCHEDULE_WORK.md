# Complete MD4 source and word-step budget

The [55-name component receipt](benchmarks/md4-complete-schedule-source-checkpoint.json)
closes **W3**, complete supported word-step accounting. It joins the
actual preparation, incremental selector, independent verifier, outer
attempt loop and computed zero-input fallback. W4 primary-version/trial-law
review and W5 P19-P20 acceptance remain open.

For every finite list of 64-byte inputs, `MD4CompleteSchedule55.complete_result`
proves exact result equality with `MD4HostComplete55.complete`.
`complete_correct_with_work` proves successful return, a valid attempt
ordinal, distinct ordinary byte messages, equal fully padded MD4 digests
and the complete finite word-step budget in one statement. No random-input,
successful-guard or average-case premise is needed for these endpoints.

| Counted source operation | Forward steps | Inverse steps | Unit-step bound |
| --- | ---: | ---: | ---: |
| Preparation, every initial block | ≤4352 | ≤88 | ≤4440 |
| One indexed candidate, `k` selected bits | 42 + k | 1 | 43 + k |
| One selected-bit edit | 1 | 0 | 1 |
| Both literal tail reads, including early rejection | ≤73 | 0 | ≤73 |
| Candidate and tail check, `k ≤ 19` | ≤134 | 1 | ≤135 |
| Independent path/distinctness/padded-digest verifier | ≤2197 | 0 | ≤2197 |

The candidate's fixed forward work is the original 11-step prefix,
the original 16-step target prefix, and the changed 15-step repair prefix:
`11 + 16 + 15 = 42`. The final repair performs one inverse step. Each
selected-bit update computes one forward word step before choosing its
signed word update. These are source-refined equations for every block
and every bit list, including repeated positions. The actual index-to-bit
selection has at most 19 entries, as proved from its finite source list.

The initial tail check is charged even when no indexed trial is needed.
Every reached indexed candidate, tail check and failed reset is retained.
The generic counted selector proves source results and dynamic trial/edit
accounting. Its uniform finite-list bound gives
`73 + 135*(2^19 - 1)` unit steps. The concrete selector refines the actual
reset-based `hostSelection`; its source proof uses the exact recursive
controller equations and does not evaluate the search to establish a price.
Resets perform word writes, charged as separate non-step operations.

Preparation and verification prices come from their checked producers,
not caller assumptions. The measured raw/verified attempt charges the
actual reached reports, including rejection. Its complete upper bound is

```text
4440 + 2197 + 73 + 135*(2^19 - 1) = 70,785,455 unit steps.
```

For `n` outer inputs, `complete_work` proves at most
`(n+1) * 70,785,455` steps. `complete_fallback_work` separately proves
the exact sum of all failed input-attempt costs plus the computed fallback
attempt. This is not a cached collision. `reference_attempt_cap` and
`reference_complete_work` instantiate the previously accepted weighted
reference budget with the independently proved prices 4440 and 2197.
The new measured implementation also proves its own bound from reached
operations; assigning those prices to the reference is not its only evidence.

The measured program's wrong-or-no-result event is equal to the checked
host-model event and is empty for every finite input list. Its measure
is zero under every input-choice measure and is therefore at most
`2^-128`. This is the complete mathematical program guarantee, including
exhaustion and fallback. It does not supply an unproved native-runtime
equivalence or a fresh probability theorem for a paper's random trials.

Forward and inverse word steps both have unit weight here. Bit tests,
signed additions outside a word-step primitive, feed-forward additions,
byte/word conversion, array access, comparisons and control operations
remain distinct operation classes. No CPU-instruction price or paper
average-three-hash claim follows from this conservative finite bound.

## Source checks and reproducibility

Five new mathematical modules compile with zero diagnostics against 171
unchanged prerequisites pinned by exact source hash. Final source compiler
time totals 35.078 seconds. The literal 55-name standard-axiom query passes
in 11.777 seconds with a 2942.590 MiB job peak. Generic accounting and
attempt transport use 2048 MiB OS caps; concrete sources and the query use
3072 MiB by the retained contained-import baseline. Lean retains its
separate internal 2048 MiB limit. Failed development and explicitly labelled
partial-prefix checks remain diagnostic evidence, separate from final checks.

The expensive failed drafts projected the old counter's metadata while
comparing concrete word-dependent expressions. The final proof uses the
generic source-controller equations directly and normalizes the uniform
arithmetic before instantiating the finite index list. Implemented opaque
report subtypes share checked source and cap proofs; they introduce no
new axiom. The final dependency/axiom query checks the actual proof bodies.

The 55 names are disjoint from the previous 2747-name MD4 receipt union,
yielding a 2802-name receipt union, without a fresh joined query. The
published global baseline stays 8691 until R11's fresh combined build.
No native solution changed or ran; all six protected draft hashes match.
The parent paper gate and full goal remain open. The full queue still has
ten acceptance rounds/31 pending units, with no parent allowance retired.

```text
python -X utf8 outputs/research/mathematics/checkpoint_md4_complete_schedule.py verify
```
