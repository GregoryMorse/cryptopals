# Concrete MD4 preparation schedules: initial writes and A5

This component proves source-result refinement and concrete forward/inverse
word-step counts for all sixteen initial target writes and the complete
seven-bit A5 loop. It advances W3.b; it does not yet price the remaining
D5/C5/B5/late preparation or the independent verifier.

| Source portion | Forward steps | Inverse steps | Claim |
| --- | ---: | ---: | --- |
| Complete initial sixteen writes | 387 | 16 | Exact for every initial block. |
| Seven A5 skip/repair branches | At most 643 | At most 28 | Every branch and protected-prefix restoration is included. |
| Initial writes through A5 | At most 1030 | At most 44 | At most 1074 unit-price steps for every input. |

The [receipt](benchmarks/md4-step-work-source-checkpoint.json) verifies
**60 exact public names in four modules**, with 40 unchanged prerequisites.
All source checks have zero diagnostics; all exact-name outputs use only
standard axioms, including empty-axiom results. The generic two modules use
2048 MiB OS caps. The concrete sources/query use 3072 MiB by unchanged
contained-import baseline reuse; actual peaks are retained. Lean's internal
limit remains 2048 MiB. Source compiler time totals 74.689 seconds and the
name query takes 8.812 seconds, peaking at 2257.629 MiB.

## What the counters mean

One forward step is an actual `MD4.roundStep`, `forwardFirst` or
`forwardSecond` evaluation. One inverse step is an actual
`recoverFirstWord` evaluation. Mask/byte/array/control operations are
separate units. These are counts for the source-shaped mathematical
schedule, including repeated uncached prefix reads, not compiled CPU
instructions or an assertion about native caching.

`MD4StepWork55.walk` counts every prefix step. `MD4FirstRoundWork55.force`
executes the same inverse target write, charging its prefix and one
inverse operation. `writeTarget` also charges every prefix read used to
construct its target. Twenty source-correspondence stages compose the
sixteen writes. Each has private kernel-checked result/count lemmas; the
public endpoint proves the complete result equals
`MD4FirstMiddleTail55.firstRoundSource` for every block. The generated
source, generator, exact original-source hashes and stage manifest are
retained and reproducible.

The target functions perform bit operations rather than hidden MD4 steps.
The final b4 target reads two reference states; the b1 target reads none.
Both distinctions are included in the proved 387/16 count. Arbitrary
forward/inverse unit prices give exactly `387*F + 16*I` for this stage.

## Complete A5 accounting

The source's c4, b4 and a5 word helpers recompute prefixes. Their forward
counts are 15, 30 and 60 respectively; substituting an assumed cached
17-step a5 read would undercount this source model. Only three of the
seven target bits need another 16-step prefix read; four targets are
literal bits.

The signed m0 correction reads the first-round prefix once. Four subsequent
inverse writes restore the original outputs, charging all old-target and
new-current prefix replays: at most 25 forward and four inverse steps for
the signed repair. A skipped bit still pays for its guard. A repaired bit
also pays for the whole restoration. Generic fold and composition lemmas
then prove the seven-bit loop's 643/28 bound and the complete 1030/44 bound.
No probability, successful-guard or cached-state premise is used.

Generic composition is important for resource use: simplifying the whole
concrete composed word circuit caused retained memory failures. Abstract
result/cost composition now passes without unfolding that circuit. All
failed/debug attempts are retained separately from final accepted sources.

## Remaining W3 exit

Continue with D5 bit-18 and high bits, then all C5/B5 corrections and late
A6/D6/C6 stages, including replay/guard work. Derive the complete verifier
price next. Only then substitute complete preparation/verification prices
into the accepted full outer-work theorem. The paper's average three-hash
claim and its trial-law assumptions remain separate. This component alone
does not close W3, R10.4b.4 or any acceptance round.

The 60 names are disjoint from the preceding 2337-name receipt union,
yielding a 2397-name union, not a fresh combined query or R11 build.
Published baseline remains 8691. No native code ran or changed; protected
draft hashes match.

```text
python -X utf8 outputs/research/mathematics/prepare_md4_first_round_work.py --check
python -X utf8 outputs/research/mathematics/checkpoint_md4_step_work.py verify
```
