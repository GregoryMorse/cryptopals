# Foundational paper source checkpoint

Subsequent progress: [R10.4a1 now closes the actual manual codec](LZSS_PROGRAM_WORK.md).
The two-repair/13-round figures below describe this earlier checkpoint.
The [current plan](PURE_MATH_ROUNDS.md) starts R10.4a2 with 12 rounds remaining.

The fresh isolated build passes **113 project sources in 36 root closures**
on Lean **4.35.0-rc3**, with **2048 MiB** per compiler and zero source
diagnostics. The new padding-oracle module has **11 exact named endpoints**
with only standard axiom dependencies. This is a checked component of
R10.4a, **not completion of the fifteen-paper scope audit or A6e.2**.

The [receipt](benchmarks/foundational-paper-source-checkpoint.json) pins
every project source, individual compiler record/log, root graph,
configuration, query and the six protected delegated hashes. External
library artifacts were reused. The fresh build uses an isolated artifact
tree; it does not update the canonical Lake cache or replace R11's final
combined source/name audit. No native challenge code changed or ran.

## P1: complete scan accounting and unique collected answers

[PaddingOracleQueryBound.lean](../lean/PaddingOracleQueryBound.lean)
composes the existing complete byte/block/CBC recovery with the actual
all-256 scan schedule used by both manual routes. It proves:

- At most 256 initial queries at each position, and at most 256 additional
  disambiguation queries at the last position.
- At most **4352 queries per AES block**, and **4352 times the ciphertext
  block count** for complete CBC recovery. This is a conservative worst
  case, with no independence or expected-cost assumption.
- Under the recovered-suffix invariant, the complete confirmed-match
  filter is exactly the correct singleton. Mapping that guess back through
  the padding byte yields exactly the intermediate byte. This covers the
  native collectors' uniqueness check rather than just early first-match
  search.

The mathematical input domain is a stable exact PKCS#7-validity predicate
on modeled CBC queries, known IV and complete byte enumeration. Oracle
interpretation remains explicit. The query accounting permits arbitrary
history states; recovery uses the existing correct-history invariant.
This is algorithmic correspondence, without an AST-verification claim.

[Vaudenay 2002](https://link.springer.com/content/pdf/10.1007/3-540-46035-7_35.pdf),
sections 3.1-3.3, supplies the byte/block/full-message construction and the
longer-padding ambiguity. Its average-case accounting and secret-IV
qualification are distinct from our conservative complete-scan bound.
No paper erratum is asserted by choosing a different accounting bound.

## P15: two evidenced mathematical omissions

Existing [LZSSLength.lean](../lean/LZSSLength.lean) proves lengths of supplied
tokens, overlapping-length savings and OTP/CBC alignment laws. Inspection
of the two manual codecs and two challenge-51 selectors finds missing
pure mathematical programs, rather than a failed compiler:

1. The greedy codec's ordered triple cache, maximal bounded match selection,
   consumed-position updates and overlapping decoder need general proofs.
2. Keeping only the first eight tied minimum scores needs exact membership,
   rank, prefix-survival and final-uniqueness conditions. A ninth tied true
   candidate may be discarded. Token-length discrimination alone does not
   prove complete recovery.

The [two detailed repair cards](PURE_MATH_ROUNDS.md#r104a1--actual-manual-lzss-program)
define exact statements, cases, dependencies, checked-certificate requirements
and acceptance receipts. They add **two rounds / 3.5-7 provisional focused
hours**, leaving **13 rounds / 10.75-23 hours plus build waits** overall.
The P1-P14 inspection is retained; no closed unrelated geometry is reopened.
The plan's P15 row and R10.4a remain open until the required mathematics
passes. A mathematical omission cannot be relabeled as delegated host work.

[Kelsey 2002](https://link.springer.com/content/pdf/10.1007/3-540-45661-9_21.pdf)
explains compression-length leakage; it does not supply the project's
particular first-eight beam law. The zlib reference is a separate route.
No arbitrary-input score-separation law or unconditional recovery theorem
is inferred from a successful fixture. Certificate acceptance must justify
the advertised mathematical recovery domain.

## Retained execution evidence

The initial no-build Lake probe exited stale at five frontiers; this is
retained as a freshness observation, not a failed proof. The isolated
dependency-order build then compiled all 113 project sources fresh.
`exponentiation.threshold=2048` avoids two old default-threshold warnings
without changing existing Lean sources. It does not disable the kernel.
The audit prints exact names and the verifier allows only `propext`,
`Classical.choice` and `Quot.sound`.

The receipt's `sourceCompilerSeconds` reports compiler time, not measured
hands-on work. Source and final query records are separate. Development
attempts for the new P1 source remain under
`outputs/research/mathematics/paper-p1-query-*-development.*`; none is
presented as a successful acceptance record. Artifacts and setup caches
are local build products, excluded from the committed evidence.

```text
python -X utf8 outputs/research/mathematics/checkpoint_foundational_papers.py verify
python -X utf8 outputs/research/mathematics/snapshot_round_plan.py verify
```

The published combined baseline remains 8,691. Source-closed R10.1-R10.3
are unchanged. R10.4a, A6e.2, publication and the full 1-66 goal remain open.
