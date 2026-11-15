# MD4 complete weighted-work component

The accounting wrapper now computes exactly the existing complete source
result and proves a finite cost for every random-block prefix and every
declared price vector. It includes preparation, all selected candidates
and edits, every failed outer attempt, independent verification and the
zero-input fallback. This is a checked component of W3, not acceptance of
the remaining primitive-price or complete P19-P20 paper obligations.

The [receipt](benchmarks/md4-full-work-source-checkpoint.json) checks
**34 exact names in three new source modules** and reuses 138 unchanged
prerequisites by hash. All new source checks have zero diagnostics; every
exact-name query uses only standard axioms, including the empty-axiom
results. Source compilation totals 15.228 seconds; the query takes 12.373
seconds. Generic accounting and the version erratum use a 2048 MiB OS cap.
The concrete adapter and query use 3072 MiB with the retained unchanged
import baseline; their peaks are 2903.648 and 2934.539 MiB. The internal
Lean limit remains 2048 MiB.

## Exact mathematical results

`MD4FiniteWork55` proves generic result projection, bounded selection and
verification, exact accumulated work when all outer attempts fail, and
complete fallback accounting. `MD4CompleteWork55` instantiates the actual
MD4 selector's existing result/trial/edit projections directly. No new
selector or alternate completion algorithm replaces the accepted source.

The adapter's `complete_correct_with_work` joins the distinct-message,
ordinary padded-digest collision with the entire finite-work bound in one
theorem. With T = 2^19 - 1 and declared nonnegative prices P, C, H, E, V:

```text
one attempt <= P + C*T + H*(1+T) + E*(19*T) + V
complete prefix of n attempts and fallback <= (n+1) * one-attempt bound
```

The whole preparation and verifier are charged once per attempted block,
including failed outer attempts. The report sums actual encountered work;
the cap reserves a verifier even when no candidate reaches it. Failed
verification is explicitly charged. Early successful prefixes stop.

The selector's checked schedule prices C=43, H=73, E=1 yield:

```text
complete mixed schedule <= (n+1) * (P + V + 73 + 135*(2^19-1))
```

P and V still price whole preparation/verification calls. The selector
units count forward/inverse MD4 steps. The mixed expression does not prove
an elementary instruction bound or a concrete forward/inverse-step price
for P and V. Those complete schedule derivations remain the next W3 task.
No three-hash average or population law follows from this accounting.

The previous memory failure is retained. Generic callback algebra alone
was insufficient while an extra concrete selector-report record introduced
expensive definitional conversion. Passing the existing field projections
directly avoids that conversion; the full source adapter now passes at
3072 MiB. Development prefix/debug checks and failed 3072/4096 attempts
are retained separately and are not accepted component proofs. The old
receipt-pinned unsuccessful draft remains unchanged outside the Lean root.

## Version-specific specification erratum

The actual scanned Japanese report was visually reviewed on all eight
pages, printed pages 357-364. Its PDF page 3, printed page 359, first line
of the left column prints the third-round additive constant as
`0x10325476`. `MD4PaperVersionErrata55` proves that this is the fourth IV
word, differs from `0x6ed9eba1`, and changes the concrete zero-state,
zero-word third-round update. This is a specification typo in that version;
it is separate from the condition/modification errors already recorded.

The original PDF has SHA-256
`7f4876cb00892ab9494a622f8cdb71d8b10be89ccc8013f4e8dfa93e065948f4`.
The retained review evidence classifies the two actual cached papers and
the two website printouts independently. Own temporary renders were
removed after inspection; original PDFs and preexisting renders remain.
The review JSON retains page/table observations and render hashes. The
full cross-version/result acceptance remains open.

The 34 new names are disjoint from the preceding 2303-name receipt union.
The resulting 2337-name union is not a fresh combined query or the final
R11 source build. Published baseline remains 8691. No native route ran or
changed, and all six protected hashes are preserved.

```text
python -X utf8 outputs/research/mathematics/checkpoint_md4_full_work.py verify
```
