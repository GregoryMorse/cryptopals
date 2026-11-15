# Explicit MD4 paper trial laws and expected work

The [15-name component receipt](benchmarks/md4-paper-laws-source-checkpoint.json)
checks the probability/expectation transport needed by W4. It does not
accept the whole version comparison or P19-P20 scope. The complete measured
program's empty failure event remains independently accepted in W3.

`MD4PaperTrialLaws55` separates three mathematical claims:

1. For any probability measure and failure-prefix events, a conditional
   mass contraction by `1003/1024` at each stage gives a `2^-128` tail
   after 4282 checks. The analogous `3/4` law gives the same bound after
   309 checks and after the full `2^19`-candidate budget.
2. For every finite probability distribution and capped count of
   additional trials, the `3/4` tail law implies an expected count at
   most three. The weighted tail-sum identity and finite geometric sum
   are proved, rather than assuming the expected count.
3. Under an explicit per-outcome price of at most
   `87 + 8*additionalTrials + overhead`, expected work is at most
   `111 + overhead`. Strictly fewer than three 48-step evaluations also
   requires `overhead < 33`. The work model is a premise of that theorem.

The mass-law premise is visible in every conditional probability theorem.
It covers every previous failure, so it is sufficient without independence.
The theorem does not derive this premise from a single candidate's marginal
success probability. For a paper interpretation, the chosen prefix events
must include all rejected/failed trials in the proposed generator. Uniform
prepared-output bits and related-mask independence remain unproved sampling
claims, not consequences of finite fair-bit enumeration.

The expected count is **additional modified trials after the initial
candidate check**. Thus the familiar unbounded ideal model has expected
three modifications and four total candidate checks. The formal result is
for every finite cap, sufficient for the actual finite search budget.
It includes a finite nonnegative normalized weight structure and the exact
weighted count/tail identity. It does not assume an expectation by definition.

The conditional average-work result does not advertise the paper's price
for the actual uncached measured implementation. The latter has its complete
independently proved finite bound and zero whole failure event in the
[complete schedule component](MD4_COMPLETE_SCHEDULE_WORK.md). The two
statements use different cost/law premises and remain separately labelled.

## Verification

The new source compiles with zero diagnostics in 14.872 seconds. All 15
literal names pass the standard-axiom query in 12.023 seconds. Nine unchanged
project prerequisites are reused by exact hash; there is no fresh combined
source build. The query peaks at 2862.648 MiB and uses a 3072 MiB OS job cap,
with Lean's internal 2048 MiB cap retained.

The initial 2048 MiB job reached its cap while loading an existing Mathlib
private artifact and reported an import read failure. The artifact's
existence was verified. That exact-source failure and its measured cap are
retained; the final source has the identical import header, with two affine
cost endpoints added. The larger cap reuses this contained-import baseline.
Earlier positive 13-name checks are labelled development evidence, not the
final source/query. No separate native runtime or challenge runner was used.

The names are disjoint from the prior 2802-name MD4 receipt union, giving
a 2817-name receipt union, not a fresh joined query or updated global count.
All protected draft hashes match. Published baseline remains 8691. W4's
primary-version/table/example/errata matrix, W5 acceptance, ten acceptance
rounds and 31 parent units remain open; this component retires no allowance.

```text
python -X utf8 outputs/research/mathematics/checkpoint_md4_paper_laws.py verify
```
