# R10.4b.4: Wang/Naito mathematical acceptance

**Open parent gate; W1-W3 accepted. Next: W4.** The corrected paper
collision uses only the 124 required conditions and complete supported
word-step accounting passes. Primary-version/trial-law reconciliation and
the P19-P20 result matrix remain. No acceptance manifest for the whole paper scope is issued yet.
Native implementation/global challenge runners stay outside this workstream.

| Step | Status and exact work | Acceptance evidence |
| --- | --- | --- |
| W1 | Checked: existing differential, correction, selector, verifier and deterministic-completion closure. | [151-source checkpoint](MD4_PAPER_SOURCE_CHECKPOINT.md): 144 rebuilt, seven shared exact-hash sources reused; 2041 existing names, standard axioms only. |
| W2 | Checked: corrected paper path without the two source-only a5 shields. | [27-source/239-name checkpoint](MD4_PAPER124_WORK.md), committed in `84c49018`. Every 16-word block satisfying the 122 printed conditions plus Naito's two fixes yields distinct manually encoded messages with equal ordinary padded MD4 digests. |
| W3 | Checked: complete source-equivalent word-step accounting, selector prices, every failed attempt and computed fallback. | [55-name complete schedule](MD4_COMPLETE_SCHEDULE_WORK.md): exact full source result, collision correctness, at most `(n+1)*70,785,455` unit word steps and an empty whole wrong-or-no-result event. Distinguish non-step costs and conditional paper averages. |
| W4 | Pending: reconcile every required primary version, correction and trial law. | Exact version/page/table mapping, confirmed algebraic errata, worked examples and explicit unproved fair-bit/related-trial laws. Classify cached website printouts separately from actual papers. |
| W5 | Pending: publish the exact P19-P20 result matrix and acceptance. | Every required result has domain, exact names, source/receipt hashes, cost units, trial law and errata. W1-W4 must pass; only then advance to R10.4b.5. |

## Accepted corrected-paper domain

Visual inspection of Wang's Table 6 gives 122 conditions. The independent
transcription in `outputs/research/mathematics/p19-table6-transcription.json`
matches those conditions in the implementation. The four source additions
are Naito's b4,32=c4,32 and a6,30=0 corrections, plus the two modifier-only
shields a5,20=b4,20 and a5,22=b4,22.

`MD4Paper124Collision55.corrected_paper_collision` now proves the ordinary
padded collision from exactly the corrected 124-condition list. The
foundation checks that both shields are absent and that the path is
inhabited. Public word algebra is reused; only path-dependent results and
reachable private support are copied, with original-source provenance.
The 239 names are disjoint from the previous 2064-name query. This is a
2303-name receipt union, not a fresh combined query or global publication.

The old 126-condition source theorem and deterministic completion remain
unchanged. No fixture or stronger-domain theorem substitutes for the
accepted corrected-paper implication.

## W3: complete supported word-step accounting, checked

The [34-name work/errata component](MD4_FULL_WORK_COMPONENT.md) now checks
complete result equality, all failed attempts, independent verification,
fallback work and the complete weighted bound. The old pinned unsuccessful
draft remains historical evidence. Do not reimplement its accounting.

The accepted generic report algebra passes without importing MD4. The
concrete adapter passes the selector's existing result/trial/edit fields
directly, avoiding the extra record projection that caused the earlier
memory failure. It preserves the actual reset selector and complete source.
`complete_correct_with_work` joins the distinct ordinary padded collision
and complete weighted cost in one endpoint.

The [60-name concrete schedule component](MD4_STEP_WORK_COMPONENT.md) now
proves the complete initial writes at exactly 387 forward/16 inverse steps,
the seven-bit A5 loop at most 643/28, and their composition at most 1030/44.
All source results refine the original functions for every input. Reuse
these counters and generic loop/composition lemmas; do not redo them.
The [90-name D5 component](MD4_D5_WORK_COMPONENT.md) also checks the
special bit-18 guard/edit/replay branch, all four high-bit iterations and
the complete C5-entry source result. Initial preparation through D5 costs
at most 1632 forward/60 inverse steps for every initial block. The
[91-name C5 component](MD4_C5_WORK_COMPONENT.md) now proves the six C5
branches and their full 1650/10 chain bound. Composed initial preparation
through C5 costs at most 3282/70, and returns a B5-ready block for every
input. The [65-name B5 component](MD4_B5_WORK_COMPONENT.md) now proves
all three B5 branches and their 540/0 chain bound. Initial preparation
through B5 costs at most 3822/70 and returns all three B5 targets for
every initial block. The [56-name late/preparation component](MD4_LATE_WORK_COMPONENT.md)
also passes. Complete preparation now costs at most 4352 forward/88
inverse steps, with source equality and successful return for every block.
The weighted bound holds for all natural step prices. W3.b is complete;
the [48-name verifier component](MD4_VERIFIER_WORK_COMPONENT.md) now also
passes. Its complete source-equivalent independent check costs at most
2197 forward/no inverse steps for every candidate. The
[55-name complete schedule component](MD4_COMPLETE_SCHEDULE_WORK.md)
now proves the actual selector's 43/73/1 prices, substitutes both producers,
and prices the complete measured attempt/outer/fallback program. W3 passes.

The completed tasks inside W3 are:

1. **W3.b: preparation schedule.** Instrument the finite preparation stages
   remaining in `MD4HostEarlyProgram55`/`MD4HostProgram55` and the late sequence in
   `MD4ExecutableSource55`. Prove result equality and a complete finite
   forward/inverse-step bound from the actual stage/bit lists. Include
   skip branches, signed repairs and every protected-state replay/guard.
   Initial writes, A5, D5, all six C5 branches, all three B5 branches and
   every late A6/D6/C6 stage are checked. Reuse
   generic truth/guard/loop/optional-result interfaces and source-aligned
   word-read lemmas; do not expand whole decidability circuits or assume
   the desired final price.
2. **W3.c: verifier schedule, checked.** The actual `stepWord`/`holds`
   condition scan costs at most 2005 forward steps. Each complete padded
   digest of a 64-byte message costs 96, giving a complete verifier bound
   of 2197 forward/no inverse steps. Exceptional indices 48/49 and both
   short-circuit conjunctions are preserved. The source result holds for
   every candidate, without acceptance premises. Other operations and
   byte/control costs remain separate units.
3. **W3.d: full cost composition, checked.** Source-refined trial and tail
   counters prove the actual 43/73/1 units. The measured complete source
   and instantiated weighted reference both satisfy the finite budget,
   including all failed attempts and the computed zero-input fallback.
   All 55 new exact names pass the standard-axiom query. Continue W4/W5.

The checked selector schedule gives C=43, H=73 and E=1, hence complete
word-step work at most `(n+1)*(P+V+73+135*(2^19-1))`. The checked preparation producer supplies
4352 forward/88 inverse steps, or 4440 unit steps; the verifier producer
now supplies 2197 forward/no inverse steps. Actual trial construction
costs 42 fixed forward/one inverse step plus one forward step per selected
bit; the two tail reads cost at most 73. Complete substitution gives
`(n+1)*70,785,455` unit word steps. No average three-hash or
concrete population claim follows from the formula. Actual source
completion retains its zero wrong/no-answer probability independently.

### Ordered W3 packages

Each package must produce a source-equivalent report for every input in
its stated domain, explicit finite forward/inverse bounds, checked source
and exact-name/standard-axiom evidence. Count every executed guard,
correction, replay and failed optional-result branch. Commit a coherent
checked package before proceeding. All five packages now pass, including
the full composition. The machine-readable contracts contain the matching
five package IDs and all five exact accepted receipt hashes. W4/W5 remain open.

| Package, in order | Exact claim and existing input | Planned checked package |
| --- | --- | --- |
| W3.b-C5-six-branches | Checked: `MD4HostEarlyProgram55.c5` refinement on every block, host order 25, 26, 28, 29, 30, 31, all guard/edit/replay paths and a complete 1650/10 chain bound; initial pipeline through C5 at most 3282/70. | [91-name proof map](MD4_C5_WORK_COMPONENT.md) and `benchmarks/md4-c5-work-source-checkpoint.json` |
| W3.b-B5-three-branches | Checked: `MD4HostEarlyProgram55.b5` refinement on every block, host order 28, 29, 31, all guard/edit/replay paths and a complete 540/0 chain bound; initial preparation through B5 at most 3822/70. The actual edits use no inverse step. | [65-name proof map](MD4_B5_WORK_COMPONENT.md) and `benchmarks/md4-b5-work-source-checkpoint.json` |
| W3.b-late-A6-D6-C6 | Checked: all three A6 branches, D6, both low-C6 branches and high C6 at 530/18; full host/executable preparation at most 4352/88, with successful return and arbitrary natural step-price bounds. The actual guard-free source is preserved. | [56-name proof map](MD4_LATE_WORK_COMPONENT.md) and `benchmarks/md4-late-work-source-checkpoint.json` |
| W3.c-verifier-schedule | Checked: exact actual path/condition and independent padded-digest results for every candidate, including exceptional indices and short-circuit cases; path 2005/0, each complete digest 96/0, entire verifier 2197/0. Bit/byte/control units remain distinct. | [48-name proof map](MD4_VERIFIER_WORK_COMPONENT.md) and `benchmarks/md4-verifier-work-source-checkpoint.json` |
| W3.d-full-cost-composition | Checked: actual 43/73/1 selector units, complete measured host-source result and at most `(n+1)*70,785,455` unit word steps for every finite input list. Joins collision correctness, all failures and computed fallback; also instantiates the accepted weighted reference. | [55-name proof map](MD4_COMPLETE_SCHEDULE_WORK.md) and `benchmarks/md4-complete-schedule-source-checkpoint.json` |

Do not replace universal source correspondence with successful fixtures,
assign the missing prices as premises, or erase rejection paths because a
later prepared-state theorem proves they are unreachable. Reuse the
accepted generic and complete preparation packages. The stage values and
incoming prefix carry checked source/cap proofs in opaque subtype definitions, avoiding
repeated kernel unfolding without adding axioms. Reuse that pattern for
the next composition. A source edit invalidates only
its exact affected dependency closure, not every earlier component.

The named price/composition tasks now pass. Their former 1-2-hour internal
allowance is historical, not measured elapsed effort. The parent .4
allowance stays retained until W4/W5 acceptance; no round or unit is retired.

## W4: primary-version and probability review

The quantified probability bridge now passes in the
[15-name paper-law component](MD4_PAPER_LAWS_WORK.md): for any probability
measure and consecutive failure-prefix events starting at the whole sample
space, a per-stage mass contraction by `1003/1024` or `3/4` implies the
4282- or 309-check `2^-128` bound. The same `3/4` law must imply an expected
number of additional modified trials at most three in every finite cap.
The finite weighted tail-sum identity, geometric bound and expected
additional count at most three are checked. The affine expected-work
theorem retains its explicit price and overhead premises. Existing exact
retry arithmetic and fair-bit enumerations are inputs. This is a checked
W4 law/expectation transport inside the retained allowance, not a claim
that actual MD4 bits satisfy the law. The
[working primary-version matrix](MD4_PRIMARY_VERSION_REVIEW.md) remains
pending complete declaration/receipt and errata rows; cover the published
appendix through Table 21 and keep unavailable raw/visual evidence explicit.

Existing primary evidence retains the Wang Table 2 rotation typo, Table 6
transcription and English Naito b2/b1 selector-guard counterexample. The
paper ledger is 48+26+13+24=111 before unspecified overhead; strictly less
than three 48-step evaluations requires overhead<33. Neither the omitted
term nor the empirical/fair-bit law may disappear from the final mapping.

The repository cache now provides the actual scanned eight-page Japanese
report, `tmp/pdfs/naito-md4-technical-report.pdf`, SHA-256
`7f4876cb00892ab9494a622f8cdb71d8b10be89ccc8013f4e8dfa93e065948f4`.
All eight pages have now been visually inspected. The retained review
evidence identifies modification/free-bit tables, corrections, examples
and work/probability claims. Four new checked erratum endpoints confirm
that page 3 prints the fourth IV word as the third-round constant. The
full cross-version/result mapping and trial-law acceptance remain open.
Reuse this confirmed constant erratum and its checked counterexamples;
the remaining review must reconcile its occurrence across versions,
rather than repeat the completed Japanese-page inspection.

The cached 18-page Wang PDF has SHA-256
`0503deca6781d3d4d5e8bb4e958737c70b1036b676e9b4a3e5bf4f524a6a59d4`;
its bytes differ from the already retained publisher-mirror version.
Record each version independently. The cached files named English eprint
and ICISC are website printouts, not the complete short/long papers.
Existing parsed primary-text evidence and raw/visual availability remain
separately labelled. Preserve preexisting cache files and renders.

For each paper law record the event, sampling/dependence premise, exact
constant, finite trial count, exhaustion and whole union allocation.
Keep the finite fair-bit 21/1024 calculation and conditional 309-trial bound
separate from actual source completion. A distribution hypothesis is
visible in theorem signatures and the final ledger.

## W5: exact scope acceptance and continuation

Produce `docs/benchmarks/paper-scope-p19-p20.json` only after all required
rows pass. Include versions/sections/tables, corrected formulas, general
collision/modification endpoints, complete supported work, explicit trial
laws and confirmed/suspected errata. Check every source/name/receipt pin.
Commit acceptance and continue immediately to conditional RC4, then the
nine-paper join. Do not reopen accepted components without exact contrary
evidence or mark the parent complete at a helper checkpoint.

The .4 gate retains its 2-5-hour open-gate allowance until acceptance,
including the completed bounded W2 repair. The full ten-round/31-unit plan
retains 8.5-18.5 focused hours plus separately forecast build waits, with
low confidence. These are allowances, not measured effort or a deadline.
New required mathematics gets an explicit statement and estimate revision.
Keep one owned compiler and preserve frozen imports while it runs.
