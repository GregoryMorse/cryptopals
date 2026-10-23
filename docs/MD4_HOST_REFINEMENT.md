# Challenge 55: complete Wang–Naito host refinement

Rounds 07 and 08 are closed under the agreed mathematical and algorithmic
scope. The reviewed production route is `multi=true, naito=true` in Python
and C#. It performs the handwritten modifier, tests the full implemented
path, constructs the differential partner, and checks distinct messages and
their complete padded MD4 digests. The manual/reference digest and encoding
routes are retained and checked.

The final endpoint is
[`MD4HostComplete55.complete_counted_collision`](../lean/MD4HostComplete55.lean).
For every finite sequence of 64-byte starting blocks, it proves that the
computed outer controller returns a distinct, digest-equal pair, with a
one-based outer count between one and the sequence length plus one.
`engineering_failure_bound` includes wrong answers and no answer and gives
probability at most `2^-128`; the actual modeled failure probability is zero.

## Host-to-proof connections

| Host operation | Formal endpoint |
|---|---|
| First round and ordered A5/D5 edits | Existing arbitrary-block target/inverse proofs; `MD4HostEarlyProgram55.before_c5_eq_source` composes the actual special D5 guard and high-bit loop. |
| Special D5 replay checks | `MD4HostD5Replay55`: the selector guards imply the exact D1 XOR, C1/B1/A2/D2 replay, unchanged A5 and the required D5 flip/target. Skip, rejection and corrected branches are explicit. |
| All six C5 source branches | `MD4HostC5Replay55`: low-bit D2 toggle and replay, signed M8/A3 toggle and four inverses, both M14 guards, replay and final targets. The extra host postchecks are derived for every eligible block. |
| All three B5 source branches | `MD4HostB5Replay55`: actual M10/M11 edits, B3 replay or exact increment, complete first/second register replay and nonzero XOR-mask checks. Bundling register comparisons avoids expanding the MD4 circuits during kernel checking. |
| Complete early and late modifier | `MD4HostEarlyProgram55` composes every early branch. `MD4HostProgram55.program_eq_source` composes these with the already-proved guard-free A6/D6/C6 host sequence for every initial block. |
| Naito trial reset and enumeration | `MD4HostSelector55.restore_trial` restores exactly M11/M15. Its first-return loop equals the mathematical selector, with precise exhaustion iff all listed trials fail. Index zero is the early unmodified candidate; positive indices are exactly `1..2^19-1`. |
| Cached second-round prefix | `MD4HostSelector55` proves the prefix through D8 is unchanged and the two recomputed C8/B8 steps equal full round two. `MD4HostProgram55.every_program_trial_has_actual_cache` derives that condition from the computed source's shields for every trial, without a supplied cache-validity premise. |
| Independent outer verifier | `MD4HostComplete55` connects the raw word result to manual little-endian bytes, then executes full-path, distinctness and padded-digest checks. Every computed candidate passes; no verifier-success premise is supplied. |
| Bounded fresh trials and exact completion | The source-shaped counted loop tries the supplied blocks, then runs the same modifier on a literal zero block. The zero-source preparation and first passing inner index 1 are kernel-certified. No collision pair is embedded in the controller. |
| Native count representation | C# uses a 64-bit counter and result field, with a widened `limit+1`. `native_count_fits_int64` proves the returned ordinal fits, including `int.MaxValue` as the random-attempt limit. The previous 32-bit loop/count could wrap at that boundary. Python's integer count already supports it. |

This is algorithmic correspondence, not Python/C# AST or compiler
verification. Valid entropy calls supply the requested 64-byte blocks;
OS exceptions and machine resource failure are outside this mathematical
statement. The C# budget parameter is a nonnegative signed 32-bit integer;
the count is now wide enough for its additional completion attempt.

## Probability and finite search

One modifier attempt tests at most the original candidate plus 524,287
indexed Naito candidates. The exact source resets after a rejected indexed
trial and returns the first passing candidate. The outer loop performs at
most `random_attempts + 1` modifier calls. Its zero-input completion uses
the same correction and selector algorithm, rather than a preloaded pair.

The paper's `21/1024`, `1/4`, IID retry calculations and related-trial
independence statements retain their explicit mathematical hypotheses.
They are not asserted as proved population laws for this fresh-block
sampler. The full implemented challenge needs none of them for termination:
the finite deterministic completion proves the entire wrong-or-no-answer
event empty, for every random prefix, even an adversarially chosen one.
See [the paper errata and probability qualifications](MD4_ERRATA.md).

## Reproduce the checks

```text
python scripts/check_md4_host_proofs.py
python scripts/check_md4_attempt_parity.py --host-model --random 16 --structured-bits 16 --batch-size 8
python -m pytest tests/test_set7.py -k "md4 or wang or naito"
dotnet run --no-build --no-restore --project CSharp -- --set 7 --test
```

The [focused axiom receipt](benchmarks/md4-host-refinement-audit.json)
records all 53 endpoints in seven source/audit pairs at `-M2048`, with only
standard foundational axioms. Generic composition and filter lemmas avoid
the excessive reduction in earlier proof drafts; the final proofs all fit
the suggested cap. Private helper proofs are checked transitively.
The [complete-attempt receipt](benchmarks/md4-host-attempt-parity.json)
records 52 matching Python/C#/Lean host-model executions and source hashes.
The earlier 644-by-15 stage comparison remains separate regression evidence;
the general arbitrary-input result comes from the new theorems.

The repository-wide generated audit remains open. These focused results do
not certify unrelated challenges or refresh earlier benchmark snapshots
after unrelated sources change.
