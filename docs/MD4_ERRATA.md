# Wang and Naito MD4 notes and errata

**Live F22 status, 2026-12-11:** [Exact remaining paper and errata gate](CURRENT_STATUS.md#read-this-first-exact-remaining-work) · [machine ledger](LIVE_CLOSURE_LEDGER.json). The checked local MD4 mathematics and version-specific dispositions do not establish final paper-edition attribution. Naito English/ICISC raw editions and `P20-T1`–`P20-T4` still need the primary-evidence decisions recorded in [the errata audit](ERRATA_EVIDENCE.md). Challenge 55's scoped result is accepted; F22 remains open.

**Live closure index (2026-12-11):** [Canonical verdict and 17-unit exit table](CURRENT_STATUS.md#read-this-first-exact-remaining-work) | [machine ledger](LIVE_CLOSURE_LEDGER.json). **63 scoped Lean results accepted; 47, 48 and 66 open; 11 gates remain.** F22/F23/F27 still require substantive paper, curve and native-source work; F24-F26/F28 are inventory, premise, build and final checks. Challenge 56 assumes unproved `H_RC4`; empirical support does not remove it. Dated next/current/deferred statements below are historical checkpoints, and uncommitted drafts are not accepted evidence.

Current mathematical scope acceptance: the
[P19-P20 receipt](benchmarks/paper-scope-p19-p20.json) joins all required
modifier/collision results, the complete supported source work, explicit
paper laws and 14 version-specific errata/model dispositions. The
[primary matrix](MD4_PRIMARY_VERSION_REVIEW.md) includes the full published
chapter through Table 21. Four extraction/layout observations remain
unconfirmed; they are not added to the confirmed print-error list. Older
open-stage notices below describe their historical checkpoints.

The current solver no longer relies on the paper's idealized `1/4` success
probability for termination. After capped random trials, it runs the same
Wang/Naito algorithm on an all-zero input block. Lean proves that source's
first passing inner trial has index 1 and is a distinct MD4 collision, and
that the complete modeled search returns a collision for every finite random
prefix. The paper probability figures below remain historical and conditional.

The Python/C# host connection is now closed too. The final
[`MD4HostComplete55.complete_counted_collision`](../lean/MD4HostComplete55.lean)
composes every early guard/replay check, the actual reset selector and its
derived cache validity, manual bytes, independent path/digest verification
and one-based outer retry. All 53 endpoints in seven pairs pass at 2 GiB
with standard-only axiom dependencies. The complete wrong-or-no-answer
event is empty for every finite supplied starting-block prefix; no IID or
per-attempt success premise is needed. The C# outer counter/result now use
64 bits so the `int.MaxValue + 1` completion count cannot wrap.
See [the precise source/proof map and limits](MD4_HOST_REFINEMENT.md).
Earlier open host-refinement statements below describe their checkpoints;
the paper's unproved distribution/independence claims remain conditional.

This ledger separates corrections stated by the authors from errors found while
implementing the papers. It covers Xiaoyun Wang et al., *Cryptanalysis of the
Hash Functions MD4 and RIPEMD* ([EUROCRYPT 2005 PDF](https://iacr.org/archive/eurocrypt2005/34940001/34940001.pdf)),
and Yusuke Naito et al., *Improved Collision Attack on MD4*
([Cryptology ePrint 2005/151](https://eprint.iacr.org/2005/151),
[long Japanese technical report](https://ipsj.ixsq.nii.ac.jp/records/44758)).

The five-page English ePrint and the eight-page Japanese report are not
interchangeable. The English version summarizes the round-three technique; the
Japanese report includes the detailed reduced-backtracking Table 7 and the
worked collision in Table 8.

## Corrections to Wang established by Naito et al.

These are findings in Naito et al., rather than new claims by this repository.

| Location | Issue | Consequence / correction |
|---|---|---|
| Wang sufficient conditions | `a6,30 = 0` is missing | The differential requires the bit to change from 0 to 1. Add the condition. |
| Wang sufficient conditions | `b4,32 = c4,32` is missing | It prevents the `a5,32` change from changing `G(a5,b4,c4)` at bit 32. Add the equality. |
| Wang modification of `d5,19` and `c5,26` | Correcting `d5,19` can destroy `a2,17 = b1,17`, which the `c5,26` correction uses | The fallback correction through `c2` and `m6` gives total success `1/2 + 1/4 + 1/8 = 7/8` in the stated fair-bit model. The short English prose's `b2` is a separate subscript error, below. |
| Wang modifications of `c5,32` and `c6,32` | Applying both modifications can destroy the extra condition `c2,23 = 0` | Naito changes the `c5,32` method; Wang's combined path succeeds with factor `3/4`. |
| Wang modification of `c5,29` | It changes `d2,20`, breaking `d2,20 = a2,20` | The printed approach is ineffective in half the cases; Naito replaces it. |

Naito's reevaluation multiplies the two missing-condition bits, the two remaining
round-three bits, and the three modification factors:

```text
(1/4) * (1/4) * (1/2) * (7/8) * (3/4)
= 21/1024
≈ 2^-5.61.
```

[Solution7_55.lean](../lean/Solution7_55.lean) checks the numerator,
denominator and cross-product exactly. [MD4Probability55.lean](../lean/MD4Probability55.lean)
enumerates the ten independent fair-bit outcomes and checks exactly 21 successes
out of 1,024. It separately verifies the `7/8`, `3/4` and `1/4` model
factors. This is a finite probability model; it does not establish that
intermediate MD4 bits from related candidate blocks are independent and fair.
Wang describes the improved collision probability as a range from `2^-6` to
`2^-2`, rather than a uniform `1/4` lower bound for every run of this
particular guard-rejecting generator. Repeating the search to reach
`2^-128` therefore requires a bound on the actual conditional failure
probability after each rejected candidate; the paper's range alone does not
supply that premise.

## Independently verified paper errors

### Japanese report, printed page 359: the third-round constant is an IV word

The actual eight-page scanned report, PDF page 3, first line of the left
column, prints third-round `t = 0x10325476`. This is MD4's fourth initial
state word. The third-round additive constant is `0x6ed9eba1`.
The primary PDF's SHA-256 is
`7f4876cb00892ab9494a622f8cdb71d8b10be89ccc8013f4e8dfa93e065948f4`;
this finding applies to those version bytes, not automatically to the
short English or published ICISC version.

The current W4 comparison separately finds the same literal constant in
the indexed primary ICISC chapter, section 2, printed page 131. Its raw
PDF and visual pages remain unavailable, so this is a primary-text
occurrence, not a second visual confirmation. The short English summary
does not specify the MD4 round constants. The
[version matrix](MD4_PRIMARY_VERSION_REVIEW.md) records these evidence
types and keeps other extraction ambiguities out of the confirmed-print
errata list. The same four algebraic constant counterexamples apply.

The [checked work/errata component](MD4_FULL_WORK_COMPONENT.md) includes
four exact results in `MD4PaperVersionErrata55`: equality with the fourth
IV word, inequality with the actual constant, the correct zero-state and
zero-word third-round update, and a counterexample using the printed
constant. The manual MD4 definition supplies the correct update directly;
no library hash implementation is used for this correction.

### Naito English section 2.2: the c2 shield uses b1, not b2

The [five-page English ePrint](https://eprint.iacr.org/2005/151.pdf),
section 2.2 on PDF page 3, repeatedly names `a2,17 = b2,17` in its prose.
Its own Table 3 instead uses `a2,17 = b1,17`. The latter is the guard for
`F(d2,a2,b1)`: changing its selector `d2` is harmless exactly when `a2=b1`.
The value `b2` is not an input to this Boolean operation.

The [checked table/errata component](MD4_PAPER_EXTENSIONS_WORK.md)
proves `c2_selector_independent_iff` and
`english_b2_shield_counterexample` in `MD4PaperCorrections55`.
For example, `a2=b2=0` and `b1=1` satisfy the prose equality while toggling
`d2` changes F. This corrects the prose's selector shield; it does not
claim a whole-word carry or probability theorem from that single bit.
The primary parsed-text comparison is recorded separately from unavailable
fresh raw/visual retrievals in the review evidence.

### Wang Table 2, row 10: rotation 11 should be 7

Table 2 lists the `d3, m9` round-one step with shift **11**. MD4's round-one
rotation schedule is `3, 7, 11, 19` for `a, d, c, b`, so a `d` step rotates by
**7**. Wang's own appendix Table 5 lists 7 for the same step, as do RFC 1320 and
the paper's preceding recurrence. The implementation uses 7. Lean evaluates
`MD4.shift 0 9 = 7`.

### Naito long report, Table 7: `d4,i+19 = 0` should be `1`

Table 7's row 14 says that changing `b3,i+19` while preserving `c4` requires
`d4,i+19 = 0`. At each bit, MD4's first-round function is

```text
F(d4, a4, b3) = (d4 AND a4) OR ((NOT d4) AND b3).
```

If `d4=1`, the result is `a4` and is independent of `b3`. If `d4=0`, the result
is `b3`, so changing `b3` changes the input to `c4`. The required condition is
therefore **`d4,i+19 = 1`**. The migrated modifier follows that corrected
condition. Lean proves both independence for 1 and a concrete counterexample
for the printed 0. The [MD4 probability model](../lean/MD4Probability55.lean) proves that the
missing `b4,32 = c4,32` equality makes the majority function independent of
the modified `a5,32` bit, and that toggling `d2,20` without compensating
`a2,20` breaks their equality. The [modification core](../lean/MD4ModificationCore.lean)
proves every backward 32-bit word update and all sixteen sequential
first-round target outputs.

The [prefix repair](../lean/MD4PrefixRepair55.lean) proves that after changing
`m0`, backward repairs of `m1`–`m4` restore the next four outputs while
keeping the changed first step. The [register-shift proof](../lean/MD4StateShift55.lean)
shows those four outputs rejoin the complete state after `m4`; unchanged
`m5`–`m15` then preserve every remaining first-round state. The
[general repair proof](../lean/MD4GeneralRepair55.lean) extends this to any
changed `m0`–`m11`. Independent handwritten [Python](../Python/Set7/md4_first_round_repair.py)
and [C#](../CSharp/Set7/Md4FirstRoundRepair.cs) helpers are checked at four
offsets and agree on a complete byte fixture. The [second-round construction](../lean/MD4SecondRound55.lean) uses that
repair to set `a5`, `d5`, and `c5` to arbitrary complete 32-bit target
words in sequence. It proves that each step leaves the full first-round
state and every earlier second-round state unchanged. Handwritten Python
and C# routes implement the same construction and agree byte for byte on
a three-target fixture. The [b5 boundary theorem](../lean/MD4B5Boundary55.lean) explains why
this four-word method stops there: if the state before `m12` and the final
round-one state both stay fixed, then `m12` itself must stay fixed. To alter
`b5` through `m12`, the modifier must also change an earlier first-round
state, as Naito's special compensation does. The remaining `b5` and later
corrections still need their own constructive proof. The
[concrete b5 certificate](../lean/MD4B5Concrete55.lean) verifies that,
on the independently generated collision block, changing `m11` bit 29
with four-word repair flips exactly `b5` bit 29, while changing `m11`
bit 30 flips exactly `b5` bit 31. Both repairs preserve the final
first-round state and `a5`/`d5`/`c5`. The same [second-round proof](../lean/MD4SecondRound55.lean)
now shows, for **any** block and replacement `m11`, that four-word repair
preserves all three pre-`b5` second-round states; the repaired `m12` is
exactly the word used by `b5`, and `b5` is unchanged if and only if `m12`
is unchanged. Python and C# reproduce the exact 64-byte certificates and
check all 32 individual `m11` bit changes on multiple blocks. This is a
general dependency theorem plus concrete trails, not a universal success
theorem for the search. The separate
[suffix repair](../lean/MD4SuffixRepair55.lean) proves that after changing
`m5`, ten subsequent words can be solved backward while preserving the
earlier five steps.

The [b5 bit-correction proof](../lean/MD4B5BitCorrection55.lean) now derives
the actual four-word modifier's compensating `m12` exactly for any block and
replacement `m11`: it is old `m12` plus the old `a4` choice term minus its
new value. It proves for any b3 mask that the choice term toggles only where c3
and d3 differ, and derives the sign of the `m12` adjustment from the old
choice bits. General full-trace theorems then derive the b5 bit-29 and
bit-31 corrections directly from explicit b3-mask and selector guards,
including the two-bit carry case. For any block, if the repaired `m12` differs by either sign of `2^16`,
zero-based `b5` bit 29 flips; either sign of `2^18` flips bit 31. These
statements include arbitrary carries in the other bits. Kernel-checked
calculations show that the two generated-block `m11` modifications create
precisely `-2^16` and `+2^18` in `m12`; Python and C# replay the same signed
deltas. Lean independently certifies the corresponding selector guards on
both generated variants. The older production modifier uses `m10` for its
`b5` high-bit branch. The [m10 certificate](../lean/MD4B5M10Correction55.lean)
now proves the exact three-word changes, all four selector guards on a
prepared generated-block fixture, rejoining of the four final first-round
outputs, and the high-bit flip via a general full-trace theorem. Its
arbitrary-block theorem proves the production three-word correction rejoins
the entire first-round state and flips `b5`'s high bit whenever all four
guards hold. The word-level lemmas establish the carry-free `m10` to `c3`
increment, shielding of `b3` and `d4`, and exact cancellation at `a4` and
`c4`. Python and C# guarded helpers replay the same fixture and reject
missing guards. Both production generators now reject candidates lacking
the guards and replay the protected first- and second-round outputs before
accepting this branch.
The same production edit also targets zero-based `b5` bit 28 with `m10 +
2^4`, `m12 - 2^15`, and `m14 - 2^15`. Python/C# now expose and replay this
variant with an exact shared fixture and guarded random blocks. Its
[arbitrary-block Lean theorem](../lean/MD4B5M10Bit28Correction55.lean)
now proves the four-guard first-round rejoin, preservation through `c5`,
and the bit-28 flip. The exact fixture is kernel-checked as an instance.
The frequency of guarded candidates and success probability of the complete
modifier remain separate obligations.

The production `m11/m12/m15` correction for zero-based `b5` bit 29 had an
incomplete guard comment: `b3` bit 16 clear, `a4` bit 16 clear and `d4` bit
16 set do not suffice on arbitrary blocks. The `a4` choice term rises by
`2^16` only when `c3` bit 16 is also set and `d3` bit 16 clear. Python and
C# now enforce all five bit conditions and replay the protected state before
accepting the edit. A checked 64-byte counterexample satisfies the old three
guards but has `d3` bit 16 set and changes the protected `a4` output. The
handwritten helpers agree on an exact successful fixture and guarded random
blocks. This is a correction to this repository's
standalone modifier preconditions; whether the paper's earlier path
conditions imply the two bits is a separate question. The
[production m11 proof](../lean/MD4B5M11Production55.lean) now establishes
the exact three-word route for arbitrary guarded blocks, including the
first-round rejoin, preservation of `a5` through `c5`, and the `b5` bit-29
flip. Its kernel-checked fixture matches the Python/C# output.

The [generated-path certificate](../lean/MD4Path55.lean) checks all 126 bit
conditions implemented by the C# verifier on the generated block: 97 in
round one and 29 later. An independent [Python replay](../Python/Set7/md4_path_conditions.py)
checks the same path. The [paper-path certificate](../lean/MD4Path55Paper.lean)
checks all 126 conditions on Naito's published collision block. The
[third-round proof](../lean/MD4NaitoThird55.lean) establishes the Table 7
masked-bit invariant: if set bits of `d4` cover every changed `b3` bit,
the `c4` nonlinear input and output stay unchanged; recomputing `m15`
then restores `b4`. It uses bitwise extensionality without a native SAT
axiom. These proofs cover the repair mathematics and two concrete trails;
the attack's particular sequence of second-round bit corrections on
arbitrary starting blocks is not yet formally established.

The third-round [direct inverse proof](../lean/MD4NaitoThird55.lean)
constructs `m11` for any selected `b3` mask. It proves that equality of
`c3`/`d3` on the mask preserves `a4`, zero `a4` bits preserve `d4`, and set
`d4` bits preserve `c4`; inverse repair of `m15` then restores `b4`.
Lean checks that the generated block satisfies all three conditions on its
19-bit free mask and proves the whole tail invariant for **every submask**.
It now constructs the corresponding full 16-word message block in
[MD4NaitoThird55.lean](../lean/MD4NaitoThird55.lean): inverse `m11` sets the
selected `b3` bits, the paper's three mask conditions preserve `a4`, `d4`
and `c4` in the actual MD4 trace, and inverse `m15` restores `b4`. The
four-output rejoin theorem then gives the exact final first-round state.
Because `m0`, `m4`, `m8` and `m12` are untouched, every one of the `2^19`
submask candidates also preserves the full second-round state through `b5`.
Matching handwritten [Python](../Python/Set7/md4_first_round_repair.py)
and [C#](../CSharp/Set7/Md4FirstRoundRepair.cs) helpers reject masks that
change an intervening output. Both replay the 19 single-bit masks and the
combined mask and agree on the exact 64-byte combined candidate; Lean
certifies its 16 message words. Both languages also implement the paper's
incremental `m11 ± 2^k` route and check it against the inverse route on
all 19 individual free bits, the full mask and 64 mixed masks. Lean now
proves the symbolic single-bit arithmetic, arbitrary sequences of
incremental changes, and equality of the resulting repaired block to the
inverse construction using kernel-checked arithmetic, without a native
bit-vector decision-procedure axiom. It also proves that the fixed 19-position
selection enumerates exactly any requested submask and preserves the state through
`b5` on the certified block. This establishes a sound block-level
candidate transformation for the certified starting block, not that every
starting block produces a collision.

The next [a6 correction proof](../lean/MD4A6Correction55.lean) models the
paper's skipped-word repair exactly: change `m1`, restore `c1` with `m2`,
restore `b1` with `m3`, leave `m4` unchanged, and restore `d2` with `m5`.
If the intervening `a2` output remains unchanged, Lean proves the entire
first-round state rejoins, the second-round state through `b5` is preserved,
and inverse targeting through `m1` reaches the requested `a6` value.
Lean further proves the paper's signed `m1 ± 2^k` choice toggles exactly one
`d1` bit for every state and bit position, and the corresponding set `b1`
bit implies the `a2` premise. Handwritten Python and C# versions check that
condition and reject changes that violate it. The full later correction
chain remains to be verified.
The resulting `a6` change can include adjacent carry bits (the generated
fixture's bit-28 update changes both bits 28 and 29), so subsequent `a6`
conditions must be replayed rather than inferred from the requested bit.

The [common skipped-word proof](../lean/MD4SkippedRepair55.lean) now covers
the same repair pattern at arbitrary first-round offsets. The
[d6 specialization](../lean/MD4D6Correction55.lean) proves that signed
`m5 ± 2^23` toggles exactly zero-based `d2` bit 30 (paper bit 31), that
the corresponding set `b2` bit protects the untouched `m8/a3` step, and
that the repair preserves the entire first
round and the second round through `a6`. The
[c6 specialization](../lean/MD4C6Correction55.lean) proves the corresponding
signed `m9` update, set-`b3` protection of `m12/a4`, and preservation
through `d6` for the ordinary c6 bit-28/29 corrections. Both Python and C#
replay the resulting `d6`/`c6` outputs because modular carries may change
additional bits. The separate
[c6 bit-32 proof](../lean/MD4C6Bit32Correction55.lean) now establishes
the m6 increment's exact bit-22 effect and the local choose-function
equations explaining why the m9/m10 decrements restore the first-round
tail under the prepared guards. A general theorem connects those five steps
to the actual MD4 prefix and proves full first-round state preservation for
every block satisfying the guards. The unchanged second-round state through
`d6` and the unconditional flip of `c6`'s high bit are proved for arbitrary
prepared blocks. It also certifies one prepared-block round
trip to the generated collision.
The [ordered low-c6 proof](../lean/MD4C6OrderedCompletion55.lean) now
establishes bits 28 and 29 in source order, and the
[separate high-bit proof](../lean/MD4C6HighOrdered55.lean) preserves both
while meeting bit 31 under its prepared guard. The
[first-round source proof](../lean/MD4C6SourceShield55.lean) establishes
the two b3 selector bits at the end of initial message modification.
The [source a5/d5 transport proof](../lean/MD4C6ShieldA5D555.lean)
carries them through those complete correction loops; c5 and later
transport remains open.
The Python and C# routes require
`c2[22] = b2[22] = a3[22] = 0`
and `d2[22] = a2[22]`, then verify first-round rejoin and the c6 bit on
replay. The c6 check detects an implementation error if it fails: carries
may affect other bits, but cannot prevent this target flip. Those are
zero-based implementation indices (paper bit 23). The
remaining later-round chain is still an open proof obligation.

The Table 7 error is specific to the detailed Japanese report; the short English
ePrint does not include Table 7.

### Naito English ePrint, section 2.2: `d5,29` should be `c5,29`

The subsection is titled “Modification of `c5,29`,” and its derivation discusses
changing `d2,20` to correct `c5,29`. Its final sentence twice says “modifying
`d5,29`.” That symbol is inconsistent with the subsection, the sufficient
condition under discussion, and the long report's Table 4. It is a typographic
substitution; the corrected subject is `c5,29`.

## Naito Table 3: carry guard and inaccurate full-word equation

Table 3 uses `m14 ← m14 + 1_11` and requires `c5,31 = 1` (one-based paper
indices). The carry from that set bit reaches the target `c5,32`; the
[arbitrary-block Lean proof](../lean/MD4C5Bit32Correction55.lean) establishes
this on the actual MD4 trace under the printed shielding conditions. The
displayed full-word equation
`c5_new = c5 + 1_31`, however, omits possible effects of a rotated modular
carry. A prepared block satisfying every Table 3 guard has
`c5 = DEB9A78E` before the update and `c5_new = 1EB9A78F` afterward:
the difference is `40000001`, not `40000000`. Independent Python/C# replay
and a kernel-checked Lean certificate agree. The target high-bit correction
still succeeds. New checked Python/C# helpers reject a deliberately absent
carry guard and reproduce the prepared round trip. The production generators
now recheck that guard and the shielding bits at the bit-32 branch, replay
the protected steps, and reject any attempted correction that misses its
target.
The [source-order suffix proof](../lean/MD4C5M14Tail55.lean) now connects
the preceding signed `m8` repairs to this branch. The four selector
shields survive those repairs, while the bit-30 result supplies the
carry guard. The checked model skips a correct bit, applies Table 3 to
an eligible mismatch, and rejects a failed guard. An accepted correction
preserves earlier `c5` targets and the five `d5` relations; it does not
assert that the carry bit remains set after being used.

## Naito c5 bit-29: the four m14 selector guards

The neighboring `m14 += 2^8` correction for one-based `c5,29` changes
zero-based `c4` bit 19. The original Python/C# generators did not enforce
the four selector conditions before this branch; a changed `c4` can then
alter `b4`, `a5`, or `d5` and invalidate the intended correction. Both
generators now require `c4[19] = 0`, `d4[19] = a4[19]`,
`b4[19] = d4[19]`, and `a5[19] = b4[19]`, then replay the protected steps
and confirm the target `c5` bit. The
[arbitrary-block Lean proof](../lean/MD4C5Bit29Correction55.lean) derives
the exact `c4` flip, unchanged `b4/a5/d5`, and corrected `c5` bit under
those guards. Python and C# manual helpers reproduce a shared prepared
block and reject an unguarded edit. As a concrete counterexample, adding
`2^8` to `m14` of the generated collision block without the `c4[19] = 0`
guard changes `b4`, `a5`, and `d5` instead of preserving them. This is an
implementation correction,
not a claimed erratum in Naito's printed path.

## Signed m8 correction for c5 bits 30 and 31

The two neighboring production branches change `m8` by a signed one-hot
delta and invert `m9` through `m12`. The sign is chosen from the old `a3`
bit so exactly one `a3` bit changes before the repair. Python and C# now
replay the four restored first-round outputs, `a5`, `d5`, and the corrected
`c5` target before accepting a candidate. The
[arbitrary-block Lean proof](../lean/MD4C5M8Correction55.lean) establishes
the exact `a3` bit flip, full first-round rejoin after `m12`, preservation
through `d5`, and the `c5` bit flips for both signs. Its two exact block
certificates match the Python/C# fixtures. These are zero-based bit 29 and
30, corresponding to one-based paper bits 30 and 31. This section records
proof coverage of the implementation; it identifies no new paper erratum.
The [source-order loop proof](../lean/MD4C5M8Loop55.lean) additionally
handles each branch's skip case and proves that the bit-30 edit preserves
the earlier bit-29 equality. Both edits preserve any already-met lower
`c5` targets and the complete `d5` state. The resulting bit 30 is the
carry precondition for the later `m14` correction; it is a stage
condition, not an invariant asserted after that later edit.

## Signed d5 bit-19 correction

The production `d5,19` branch chose the sign of its `m1` edit from the old
`d1,14` bit but unconditionally subtracted `2^13` from `m4` and `m5`.
When the old `d1` bit was one, the changed Boolean term moved in the
opposite direction, so those fixed subtractions could fail to restore
`a2` and `d2`. Python and C# now compensate with the opposite sign of the
`m1` edit, require the three selector shields, and replay `c1/b1/a2/d2`
and the `a5/d5` target before accepting. The
[Lean module](../lean/MD4D5M1Correction55.lean) proves the signed `d1`
toggle, selector and compensation algebra, and that the three production
guards imply all four protected outputs replay. This rejoins the entire
first-round state and corrects the `d5` target bit for every guarded block
whose target relation was initially wrong. Exact add and subtract
certificates match the Python/C# fixtures; their runtime replay checks
provide a separate implementation check. The source-shaped first-round and
`a5` proofs below establish these guards before the `d5` branch in Lean;
the generator-wide collision probability remains to be bounded. This is an implementation
correction, not a claimed erratum in Naito's paper.

The [Naito prefix module](../lean/MD4NaitoPrefix55.lean) now proves the
first four source-shaped target edits establish all three selector guards
and the initial `d1` sign bit. Subsequent first-round writes to `m4`–`m15`
cannot change these earlier outputs. Multi-step repairs that revisit the
earlier message words need separate treatment. The
[first-eight-output proof](../lean/MD4FirstLowGuards55.lean) follows the
Naito/multi-step `a2`, `d2`, `c2`, and `b2` target operations. For every
starting block it proves that the inverse writes force the `d2`/`c2`/`b2`
bit-16/17 clears, that subsequent `m8`–`m15` writes retain them, and that
the prepared `d5` selectors also survive. The low `c5` guards then pass
through the `a5` and `d5` repairs. The complete `a5` loop supplies the
remaining `m14` selector relation; full candidate success probability
is a separate obligation. The
[m14 selector-core proof](../lean/MD4FirstM14Guards55.lean) now follows the
source's exact `d4`, `c4`, and `b4` targets, including the long forced-one
mask in `d4`. It derives the three first-round selector relations at bits
19 and 21 and preserves them through all modeled `a5` edits and the complete
`d5` loop. The complete `a5` correction loop now proves it matches `b4`
at those two bits. The
[a5 selector module](../lean/MD4A5Selector55.lean) now covers the next such
repair: all seven signed high-bit `m0` edits leave `a1` bit 13 unchanged,
while the inverse `m1`–`m4` updates replay `d1/c1/b1/a2`. Thus any subset of
the production `a5` corrections preserves the three selector guards and
initial `d1` sign before the `d5` branch.
The [high-bit `d5` loop proof](../lean/MD4D5HighLoop55.lean) covers the
remaining four positions, including skipped edits. It proves that each
`m4` change followed by inverse `m5`–`m8` repair fixes the selected
`d5 = b4` bit without losing any earlier `d5` condition. The complete
source-order loop preserves `a5`, the first-round state, and bit 18; it
composes with the preceding `a5` and signed `d5` proofs, including the
bit-18 skip when already matched. The later `c5` and ordered `b5` stages
are now proved; the subsequent correction chain and overall attempt
probability remain open.

## Inverse m6 fallback for c5 bits 26 and 27

The remaining `c5mods` branch targets zero-based c5 bits 25 and 26 with
`m5 += 2^(i-16)`, `m8 -= 2^(i-9)`, and `m9 -= 2^(i-9)` for target bit `i`.
The first repaired implementation required four guards, including
`a2[j] = b1[j]`, to stop the changed `d2` bit from altering `c2`. The
[three-word Lean proof](../lean/MD4C5M5Correction55.lean) still documents
that valid special case. Python and C# now also recompute `m6` by inverting
the first-round `c2` step after the `m5` edit. This restores `c2` even when
`a2[j] != b1[j]`; only `d2[j] = 0`, `c2[j] = 0`, and `b2[j] = 0` remain as
guards, where `j = i-9`. The
[arbitrary-block fallback proof](../lean/MD4C5M6Fallback55.lean) establishes
the exact four-word edit, full first-round rejoin, preservation through d5,
and both c5 target-bit flips. Two exact Lean certificates match Python/C#
fixtures with the selector equality absent and `m6` actually changed.
Both generators replay the protected outputs and target before accepting.
This corrects the implementation; it is not a claimed paper erratum.

## Ordered b5 correction and guard transport

The production `b5` loop tests zero-based bits 28, 29, then 31 on the
current block, so proving each correction in isolation does not establish
that the loop succeeds. The [ordered branch proof](../lean/MD4B5Ordered55.lean)
shows the bit-28 edit retains the bit-29 and bit-31 selector guards, the
bit-29 edit retains the bit-28 target and bit-31 guards, and the bit-31
edit retains both lower targets. The
[composition theorem](../lean/MD4B5OrderedCompletion55.lean) proves the
three accepted branches and their executable `Option` wrapper produce all
three `b5` targets while preserving all five earlier `c5` targets. These
are proofs of the corrected implementation, not additional claimed paper
errata. The [signed `a6` bit proof](../lean/MD4A6SignedBit55.lean)
establishes the selected bit flip despite possible higher carries, and the
[ordered `a6` stage](../lean/MD4A6Ordered55.lean) preserves lower targets
and the state through `b5` under its three `b1` shields. The
[source-shield proof](../lean/MD4A6SourceShield55.lean) establishes those
bits after all first-round target writes. The
[shield-transport proof](../lean/MD4A6ShieldTransport55.lean) preserves the
full `b1` output through the exact `a5/d5` stages. The
[c5](../lean/MD4A6C5Shield55.lean) and
[b5](../lean/MD4A6B5Shield55.lean) source-branch proofs preserve it through
the remaining stages, and the [composition theorem](../lean/MD4A6SourceCompletion55.lean)
reaches all three checked `a6` targets.
The [source-to-d6 proof](../lean/MD4D6SourceCompletion55.lean) now
transports the required `b2` shield through `a5/d5/c5/b5/a6` and verifies
the checked signed `d6` branch. The source-order `c6` stage remains open.

## Probability and complexity qualifications

The [15-name law/expectation component](MD4_PAPER_LAWS_WORK.md) now proves
the conditional probability statements on failure-prefix events of any
probability measure, as well as the finite weighted expected additional
count and work bounds. A `3/4` history-wise contraction gives at most
three expected **additional** modified trials after the initial candidate.
The expected-work result also requires its affine price premise and an
overhead below 33 for a strict three-hash bound. No actual MD4 population
law or implementation average is silently asserted by those theorems.

The inverse m6 fallback now covers the selector conflict identified in
Naito's `7/8` calculation for c5,26. The generator still rejects candidates
when the remaining three guards or other later-stage conditions fail. Thus
the paper factor is not yet a success lower bound for the entire implemented
generator; those rejected cases must be included in its probability proof.

Naito's long report gives the round-three search probability as

```text
1 - (1 - 1/4)^(2^19) ≈ 1.
```

That equation assumes independent trials, or at least an equivalent conditional
success lower bound across the tested modifications. The paper does not prove
independence of the `2^19` related candidates. The repository therefore labels
the statement as conditional. Full independence is stronger than necessary:
a conditional success probability of at least `1/4` after every previous failure
also gives failure at most `(3/4)^309 < 2^-128`. Lean proves 309 meets that exact
arithmetic bound and 308 does not; the implementation still must establish the
per-attempt premise for its own starting-block distribution and corrected modifier.
The [adaptive conditional-factor theorem](../lean/MD4Probability55.lean) also
allows the failure rate to vary by attempt: any 309 conditional failure
numerators at most three out of four give the same bound. Independence is
therefore unnecessary once that per-attempt premise is proved.
Runtime code hashes both messages and never returns an unverified collision.

The paper's “three MD4 computations” is step-equivalent average-work
accounting. The published [ICISC version](https://doi.org/10.1007/11734727_12),
section 6 on printed pages 140-141, includes an unspecified additional-steps
term. One ordinary evaluation plus 26, 13 and 24 steps totals **111 before
that term**. The checked `complete_paper_ledger` proves that a strict
three-times-48 bound requires overhead below 33; the nonstrict bound permits
33. This arithmetic does not prove the paper's average-work assumptions or
bound its unspecified overhead. The reported estimate is not a portable
wall-clock bound, and the related-trial search shares intermediate work.

## Representation traps

Paper bit positions are one-based; Python and C# masks are zero-based. A paper
condition on bit 32 therefore uses mask `1 << 31`.

Each eight-hex-digit message item is an MD4 **32-bit word**. It must be serialized
little-endian before hashing. Treating the printed line as a network-order byte
string does not produce the collision.

Wang Table 3 distinguishes `H`, the one-block compression state without message
padding, from `H*`, the ordinary padded MD4 hash. For the first vector:

```text
compression state H = 5f5c1a0d 71b36046 1b5435da 9b0d807a
padded digest H*    = 4d7e6a1defa93d2dde05b45d864c429b
```

Naito's long-report Table 8 prints the unpadded compression state
`23082a62 358603c7 76b33ed2 95e220d9`. The corresponding ordinary padded MD4
digest is `defb44f0bfd55db407cd074eb10d633a`. Python, C# and Lean check both paper
compression states and both full padded collisions.

## Implementation policy

The message modifier is derived from the preserved 2019 implementation. Its
public wrapper accepts only the reviewed Naito-corrected path and verifies
every returned collision. Both languages now run reference and explicit manual
serialization, differential, MD4 compression and digest routes, while the
modifier itself is handwritten. [MD4Generated55.lean](../lean/MD4Generated55.lean)
certifies the generated fixture collision in addition to Wang and Naito paper
vectors. The fixture now feeds Naito's printed random starting block directly
into the modifier; a previous SHA-256 fixture stream treated that block as a
seed and therefore exercised a different starting message. The 309-attempt
outer limit is a *conditional* paper-model planning budget: its `2^-128`
exhaustion claim needs a per-attempt success lower bound of `1/4` that has
not been proved for the fresh-block sampler. The implemented solver now
completes with the Lean-certified zero-block algorithmic fallback; it checks
the path and both digests before returning. The complete Wang/Naito
path-to-collision implication and source-order correction chain are formalized.
