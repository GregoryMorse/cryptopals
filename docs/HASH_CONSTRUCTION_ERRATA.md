# Hash-construction paper errata

> **Live verdict (2026-12-12; checked proof cutoff 83ce4860):** 63/66 scoped Lean challenge results are accepted on stated domains and source laws; 47, 48, and 66 have no accepted full result; none is deferred. The complete 1-66 release is OPEN: 16 identified exit tests in 11 gates. F07-B/C and F21-A/B cover the three result claims; F22/F23/F27 still require substantive paper, curve/source, and host review; F24-F26/F28 freeze, audit, build, and reconcile. 56 is conditional on unproved `H_RC4`; its empirical sample does not prove the true population law. [Live status](CURRENT_STATUS.md#snapshot-what-remains) | [machine ledger](LIVE_CLOSURE_LEDGER.json).
> **This ledger:** F22: local corrected mathematics is checked; the complete paper-edition and clause reconciliation remains open. Earlier dated progress and queue statements below are historical evidence, not current gate dispositions.

This ledger covers the scoped Joux/Kelsey/Schneier/Kohno mathematics.
It is separate from [MD4 paper errata](MD4_ERRATA.md) and
[Cryptopals text errata](CRYPTOPALS_ERRATA.md). The
[eleven-name Lean receipt](benchmarks/collision-paper-errata-source-checkpoint.json)
checks the counterexamples and corrected length identities below.

## P17-E1: reversed storage breaks the generated chain and bit weights

**Confirmed in the author-hosted 17-page version**, PDF pages 7-8,
section 3.2, `MakeExpandableMessage` and `ProduceMessage`.
[Primary PDF](https://www.schneier.com/wp-content/uploads/2016/02/paper-preimages.pdf).
The reviewed PDF has SHA-256
`0b1d55647208e9181c4b616c4a4c2d38c754d5431d13d0cf122c64ab507379e4`.

Construction advances the compression state while generating increasing
weights, but stores the pairs in reverse order. Expansion reads the stored
pairs forward and selects them using low-order bits first. These conventions
are incompatible. At `k=2, L=3`, the selected fragments have four blocks.
More generally, setting only the lowest bit produces
`k + 2^(k-1)` blocks instead of `k+1`, for every `k>=2`.

Changing bit order alone does not repair state-dependent chaining. Lean's
explicit finite compression function has 256 states and 256 block symbols.
Its first valid pair takes state 0 to 1; its second takes 1 to 2. All four
chronologically concatenated choices reach state 2. Reversing the pair order
can instead give state 204 and can destroy mutual collision. These are
kernel-checked counterexamples, not claims about a real hash's differential
behavior or sampling distribution.

Two consistent repairs are:

- Store increasing-weight pairs in generation order and retain low-first bits.
- Generate decreasing-weight pairs in forward state order, store them in that
  same order, and select using the corresponding high-first weights.

The checked `CollisionRetryExpandable.build` and `expand_to` follow the second
convention. General generated-stage/length correctness is in the existing
[composition receipt](COLLISION_COMPOSITION_COMPONENTS_WORK.md); the finite
counterexample is additional evidence for the printed indexing defect.

Exact errata endpoints include `printed_length_counterexample`,
`reversed_chain_counterexample`, `reversed_choices_not_colliding`,
`corrected_low_first_example` and `reversed_low_bit_length_mismatch` in
`Cryptopals.CollisionPaperErrata`.

## P17-E2: inconsistent IV and processed-block indexing

**Confirmed indexing inconsistency in the same version**, PDF page 10,
section 4.2, `LongMessageAttack`. The IV is labelled `h[-1]`, while the
prefix length and terminal block convention use processed-block counts.
An intended indexing convention must be chosen consistently.

With zero-based block indices and `L` target blocks, matching state `h[j]`
means matching after `j+1` blocks. A `j-1`-block expandable prefix, one
bridge, and the suffix beginning at block `j+1` total only `L-1` blocks.
Lean checks this identity for every positive eligible index. Correct
zero-based indexing uses a `j`-block prefix. Equivalently, use the number
`i=j+1` of processed blocks: prefix length `i-1`, one bridge, and suffix
`target.drop i`. Lean checks both corrected identities.

Using `h[0]` for the IV and one-based message blocks is a consistent repair
of the printed algorithm's other formulas. This intended convention is our
interpretation; the confirmed fact is that the printed conventions cannot
all be used together. The source routes use explicit processed counts:
`target.take i`, prefix length `i-1`, and `target.drop i`.

Exact endpoints are `zero_based_bridge_length_loss`,
`corrected_zero_based_bridge_length` and
`corrected_processed_count_bridge_length`.

## P18 qualification: small duplicate-parent risk is still a bad event

The paper's small expected duplicate-parent contribution is an asymptotic
qualification, not a confirmed paper error. Our engineering guarantee counts
such rejections explicitly in the retry tape and complete failure event.
The checked pairwise construction is also distinguished from the paper's
dynamic matching construction; their costs must not be interchanged.
[Primary NIST PDF](https://tsapps.nist.gov/publication/get_pdf.cfm?pub_id=150629),
section 2, PDF pages 6-7.

## Verification scope

All eleven exact names pass the standard-axiom audit. The final source check
takes **6.937 seconds**, the query **6.244 seconds**, both with an OS-enforced
**2048 MiB** budget and no larger retry. Peak job memory is **1882.387 MiB**.
The primary PDF was rendered and the relevant pages inspected directly.
Temporary rendered pages are removed after inspection; the original URL,
PDF hash, page references and mathematical evidence are retained here.
The cached full paper is not distributed in Git.

```text
python -X utf8 outputs/research/mathematics/checkpoint_collision_paper_errata.py verify
```

This component establishes the specified errata. It does not close the
remaining P16-P18 algorithm-variant/cost acceptance or any whole parent gate.
