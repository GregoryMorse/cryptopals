# Bounded manual sampler: source and one-request law

This checkpoint accepts 23 mathematical declarations in `UniformBelowSource`,
`UniformBelowCounting` and their literal-name audit. It is a dependency of
R47-C2-SAMPLER, not completion of that package or challenges 47–48.

The manual sampler reads a finite prefix, returns the first word less than the
positive bound, and counts every word it consumes. It does not call a library
random-number generator. With an attempt cap M it uses at most M words; an
exhausted request uses all M available words. A returned value is an actual
source word in the required range.

For bound N ≤ word-space W and uniformly distributed source tables of M words,
the checked counting statements give:

- Each accepted value has the same exact number A of source tables.
- Successful tables number N·A.
- Exhausted tables number (W−N)^M.
- The complete partition is (W−N)^M + N·A = W^M.

Thus uniformity conditional on a successful **single request** follows by
normalizing these counts whenever the success event has positive mass. The
receipt accepts the exact count identity; it does not pretend to have joined a
measure-theoretic conditional probability, a physical entropy source, multiple
requests, adaptive/stopped offsets or an entire recovery result.

The proof reuses the accepted first-good exchangeability theorem from
`Rsa39FirstPrimeLaw` and finite avoidance counting from
`CollisionUniformCounting`. Every reused project source is pinned by exact hash.
The source table is a mathematical probability space, not a claim that the
runtime must allocate a table of every possible random input.

All three fresh checks pass on Lean 4.35.0-rc3, with internal memory capped at
2048 MiB. The Std source also uses a 2048 MiB Windows Job cap. The Mathlib
counting source and audit use the previously justified 3072 MiB envelope; the
retained 2048 MiB contained-import failure is
`outputs/research/mathematics/padding-completion-source/PaddingUniformBudget-windows-memory-2048.json`.
The largest final peak for this checkpoint is 2305.148 MiB. Failed development
sources, terminal diagnostics and resource records remain in its isolated
sampler archive; accepted earlier archives were not rewritten.

The acceptance receipt is
`docs/benchmarks/padding-bounded-sampler-math-proofs.json`. Reproduce its evidence
checks with:

```text
python -X utf8 outputs/research/mathematics/checkpoint_padding_bounded_sampler.py verify
python -X utf8 scripts/check_pinned_math_evidence.py docs/benchmarks/padding-bounded-sampler-math-proofs.json
```

These commands validate retained source/name/axiom evidence. Fresh compilation
uses the isolated `run_padding_sampler_with_os_cap.py` registration.

Still required before R47-C2-SAMPLER closes: derive the joint accepted-output
law for all requests, bridge actual consumed/stopped source blocks to that law,
and charge the whole sampler exhaustion event against its 129-bit allocation.
The separate controller/readout convergence, efficient work bound and whole
failure-event join remain open. No practical random-multiplier interval
fallback or two-million-query guarantee is certified by this checkpoint.
