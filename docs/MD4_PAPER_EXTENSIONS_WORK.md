# Checked MD4 table, errata and selector accounting

This component adds **23 checked results** in `MD4PaperTable55`,
`MD4PaperCorrections55` and `MD4SearchWork55`. The joined literal-name
query checks **2,064 names in 147 root modules**, including the 2,041
existing names in the [source corpus checkpoint](MD4_PAPER_SOURCE_CHECKPOINT.md).
The graph contains 154 source modules. Existing exact-hash source checks
are reused; this is not R11's fresh combined build or a new global total.

The independently transcribed primary Wang Table 6 has 122 conditions.
Lean checks their inclusion in the implemented 126-condition path and
proves the implication for every block. The corrected paper specification
adds precisely Naito's two conditions and has 124 entries. The two extra
a5 implementation shields are excluded from this specification. The
reverse implication needed to prove collision from only the 124 conditions
is still an explicit [W2 repair](MD4_PAPER_SCOPE_WORK.md).

The short English Naito prose's b2 selector guard is not the guard used
by F(d2,a2,b1) or by its own Table 3. The general Boolean theorem proves
selector independence exactly when a2=b1, and a counterexample shows
a2=b2 alone is insufficient. This does not assert an unproved population
law or a full-word carry property from a single Boolean condition.

The long version's nominal ledger is 48+26+13+24=111 **before** its
unspecified additional-steps term. Exact arithmetic proves that a strict
three-times-48 bound requires that overhead to be less than 33; the
nonstrict version permits 33. No overhead/average distribution estimate
is silently supplied by this arithmetic result.

The actual reset-based selector is instrumented with candidate and
incremental-edit counts. Its report returns exactly the existing selector
result. It tests at most 2^19 tails, including the original candidate;
constructs at most 2^19-1 indexed candidates; and applies at most 19 edits
per indexed trial. Exhaustion consumes every listed index. A separately
named forward/inverse-step schedule price is at most
`73 + 135*(2^19-1)`. It excludes preparation, final verification and
non-step operations, and is not a complete native runtime bound.

The full outer counted-work wrapper is **not accepted**. Its complete
candidate source and failed compilation records are retained outside the
accepted Lean root, at
`outputs/research/mathematics/drafts/MD4CompleteWork55-full.lean`.
The implementation source still has its independently checked finite
completion/zero-failure theorem. This pending work-accounting wrapper
does not invalidate that theorem, and its missing proof is not replaced
by a claim of complete work coverage.

All three new source checks have zero diagnostics. Table and Boolean/
ledger sources use a 2048 MiB OS cap; the selector uses 3072 MiB with the
unchanged contained-import failure baseline retained. Lean's internal
setting remains -M2048. The joined query uses 3072 MiB and peaks at
3029.621 MiB. Every exact name has standard-only axiom dependencies.
Development failures and warnings remain hashed separately.

Primary review evidence pins the Wang PDF/transcription and labels the
temporary reviewed renders as removed. Fresh Japanese raw retrieval is
unavailable; the short English and published long text comparisons are
labelled by evidence type. No unavailable PDF hash or completed version
comparison is invented. The PDF caches are not distributed in Git.

No native code changed or ran. R10.4b.4, A6e.2 and the complete goal remain
open. Continue W2, then complete W3-W5 in the same unit.

```text
python -X utf8 outputs/research/mathematics/checkpoint_md4_paper_extensions.py verify
```
