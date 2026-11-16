# Complete fixed-block sampler law and source-separation budget

This checkpoint closes **R47-C2-SAMPLER for the explicitly defined fixed-block
manual route**. It adds 41 Lean declarations in four mathematical sources and
one fresh literal-name/standard-axiom audit. It does not close C2-SOURCE,
C2-JOIN, C3, F07 or either challenge 47–48.

## Concrete source policy

Let N be the positive accepted population, W the raw word-space, M the attempt
cap and T the request cap. Request i reserves words with indices
`i*M, …, i*M+M−1` in a single finite source prefix. The already checked manual
sampler returns the first word below N, or none after M rejections. Unused words
in a reserved block are discarded; the next request starts at the next block.

`UniformBelowLayout` defines this index arithmetic and an explicit equivalence
between the flat prefix and the request/attempt table. It proves disjointness,
index bounds and exact event-cardinality preservation. No stopped-offset
independence premise is added. **The variable-consumption stream alternative
is not certified here.** A future controller/native binding must select this
fixed-block policy or separately prove the alternative's source law.

The source prefix is a probability model; it need not be stored in one array.
The full reserved source budget is M·T words, including discarded positions.
Actual first-acceptance inspections total at most M·T. Neither count excludes
requests that fail.

## Joint distribution, including unsuccessful requests

The accepted single-request checkpoint gives equal multiplicity A for each
value in `[0,N)`, and the exact partition

```text
(W−N)^M + N*A = W^M.
```

`UniformBelowProduct` derives these stronger, arbitrary-request results:

- Each accepted T-tuple has exactly A^T raw source tables.
- Distinct output-tuple fibers are disjoint.
- A selected set E of tuples has exactly |E|*A^T source tables.
- All-success tables number (N*A)^T and have positive mass when M>0.
- The conditional uniform joint law is the exact cross-multiplication identity
  `selectedSourceCount*N^T = |E|*allSuccessCount`.

Thus independence of accepted values, conditional on all requests succeeding,
is a proved finite product law, not an assumed property of accepted draws.
The word-source law remains explicit: the flat raw-word prefix is uniform
over all W^(M*T) possibilities. No claim about a physical entropy provider or
its software implementation is inferred from a count theorem.

`UniformBelowTransfer` separately bounds any request exhausting, transports
arbitrary ideal accepted-tuple failure allocations to the actual source,
and proves that two (bits+1)-bit allocations cover their complete union with
a bits-bit bound. These statements include requests with no output.

## Exact 128-bit source event

`PaddingSampler128` combines this law with the accepted exact separation
geometry. On the displayed domain

```text
B >= 2, B even, 6B <= N < 65536B,
0 <= message < N, (message*inverse) mod N = 1,
N <= W <= 2N,
T = 262144*(129 + bitLength(N)),
M = 129 + bitLength(T),
```

define Bad as the union of:

1. At least one of the T actual bounded requests returns none.
2. All requests return values, but at least one distinct canonical rival has
   no observation accepting the true message and rejecting that rival.

The new theorem proves both exact integer and rational statements:

```text
|Bad| * 2^128 <= W^(T*M)
|Bad| / W^(T*M) <= 1 / 2^128.
```

Both 129-bit allocations are inherited from checked exact counts; there is
no empirical input, invented accepted-draw law or uncounted rejection event.
The binary-source specialization derives `N <= 2^bitLength(N) <= 2N` from
positive N, so those two rejection-rate admissions are discharged.

Outside Bad, the proof constructs the actual returned query tuple, supplies a
contradicting observation for every wrong canonical rival, and proves that
any candidate consistent with all those observations equals the true message.
This is a source-derived identifiability theorem. It does **not** provide an
efficient method for computing that candidate from its potentially fragmented
constraint representation.

For the existing 256/768-bit count envelopes, M is 156/157 and the full reserved
word caps are 15,744,368,640 / 36,917,477,376. These conservative mathematical
caps are not a recommended recording/run configuration, a benchmark, or a
certificate of a practical interval fallback. No such experiment ran.

## Remaining obligations and evidence

The actual bounded efficient controller/readout and its time/storage analysis
remain **C2-SOURCE**. **C2-JOIN** must show that every actual wrong/no-result
outcome lies in the proved source event, including all optimized/fallback
work. C3 must still compose RSA admission, blinding, nonunits and bytes. A
unit-message separation result alone does not settle those cases.

All five fresh source/query checks pass on Lean 4.35.0-rc3 with internal
2048 MiB caps and justified 3072 MiB Windows Jobs; largest final peak is
2358.629 MiB. The retained contained-import 2048 MiB failure remains in
`padding-completion-source/PaddingUniformBudget-windows-memory-2048.json`.
Every failed source, diagnostic and resource record is retained in the new
isolated joint-sampler archive. Earlier accepted archives remain immutable.

Receipt: `docs/benchmarks/padding-sampler-joint-math-proofs.json`.

```text
python -X utf8 outputs/research/mathematics/checkpoint_padding_sampler_joint.py verify
python -X utf8 scripts/check_pinned_math_evidence.py docs/benchmarks/padding-sampler-joint-math-proofs.json
```

These commands verify retained proof evidence; they are not a fresh full
project build. No native protocol code changed or ran. All six protected
delegated source hashes remain unchanged. The published combined baseline
remains 8691 and the larger goal remains active.
