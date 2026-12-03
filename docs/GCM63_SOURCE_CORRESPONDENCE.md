# Challenge 63 source correspondence

Status: admitted mathematical result closed on 2026-12-03. The Python/C#
manual-route source correspondence is an algorithmic review, not AST-level
verification. The complete stated attack-plus-receiver bit-position account
is in `GCM63WholeRunWork63`; older open-gate sections below are historical.

Current state: the checked theorem joins authentic AES captures, key
recovery, a fresh accepted full-tag packet, the four-stage attack charge,
and a source-call-tree charge for the captures, receiver and independent
key check. The final bound is 2,544,560,049,883,407 bit positions; the
failure event is empty on its admitted domain. The pinned manual Python/C#
route and focused/full host checks support the source mapping. Release
packaging and literal compiler verification remain separate.

## Pinned source

All hashes are SHA-256 after CRLF-to-LF normalization.

| Source | Hash |
| --- | --- |
| Python/Set8/Solution8_63.py | 51a80aed43a314b1d01c1f7cc5ae31d203faca9a141a222381d513d3e23f4349 |
| CSharp/Set8/Solution8_63.cs | 75936f0ed9a921ea84bb1065337209993622c06fbc64849a8dbfb5ce87dd9b5c |
| Python/Set8/gcm.py | 1842d72040bbbfe59f2070751d5f1060880fbe052e3c96e10d795de49f132629 |
| CSharp/Set8/Gcm.cs | df5c5dd900f978b4713c0a8ee6d7c51fb0b1d18d8d98f572ef3646fcb7544891 |
| Python/Set8/gf128.py | f6f89417d81779a8359c28911219906b46a9b9dc48e50e2200967b965a668c2f |
| CSharp/Set8/Gf128.cs | 03c475209ef36c31cdf5bb28e6cf166c1ecfe82d027aae4688f96aeb3dba75ca |
| tests/test_gcm63_manual_sort.py | 7d1e4d56c1a4ca1c0463ab3ba06446804422e95f97d56bedfe6180b6c9a61917 |
| CSharp/Set8/Checks.cs | 6db951521c268544ec43af44acce3937fba5101a75c3e9491591987e5358391e |
| tests/test_gf128_factorization.py | ac4f7fdba7d6239833357563f7a0f9c96f0409fe79cb743efb6b2de6f583cd86 |

## Mathematical mapping

1. Both attack functions submit three 48-byte chosen messages with the same
   9-byte AAD. Their first plaintext bytes are 0x54 and 0x41. Each victim
   stores one key and one nonce and calls manual GCM for every capture. Both
   CTR implementations start from the nonce-derived counter and increment
   before the first block; hence their first ciphertext bytes are 0x54 XOR
   stream[0] and 0x41 XOR stream[0]. The Lean common-stream distinction and
   byte-to-word admission are in GCM63ByteAdmission63. This is a source review
   of counter setup, not a Lean theorem about Python/C# execution.
2. Both polynomial builders pad AAD/ciphertext to 16-byte blocks, append
   their byte-length-derived length block, take tag XOR as constant
   coefficient, and align each block at the GHASH power of its reverse
   position. GCM63ByteCheckedAttack63 connects the admitted bytes to the
   checked Lean polynomial. Both linear-roots routes call their checked
   polynomial factorizer and read linear factors; the proof uses those roots.
3. Both host routes scan every root against the three tag/GHASH-derived
   masks, then select the independently recovered one-block key only if it
   is in that matching set. GCM63CheckedCertificate63 and
   GCM63CandidateScanBitWork63 prove that selection, with at most four
   candidates for this input.
4. Python's enumerated first-byte XOR and C#'s in-place first-byte XOR with
   0x80 implement the same mutation. GCM63ChosenByteMutation63 proves that
   the five-block framing is retained and its block list changes for any
   48-byte ciphertext. Its actual-flip theorem applies the mutation to the
   accepted fresh-packet result. Both hosts keep the source packet's nonce
   and AAD and derive the new tag as recovered mask XOR GHASH.

## Focused executions

- Python module Python.Set8.Solution8_63: exit 0; two polynomial candidates;
  recovered key 9e1b13854681f2f641daf1e1ecdc8563; fresh forgery accepted.
- C# runner episode 8.63: exit 0; the same candidate count, recovered key
  and accepted-forgery output.

These executions corroborate this fixture. They do not prove the host
factorization runtime bound, establish complete operational equivalence of
Python/C# to Lean, or extend the claim to arbitrary oracle implementations.
The new GCM63CaptureModel63 theorem now proves authentic captured tags,
a common deterministic CTR byte, distinct chosen one-block ciphertexts,
and recovery of the true key from their actual full tags. It composes
these facts with the checked fresh-packet theorem. The abstract stream may
be the manual AES counter stream, but literal Python/C# AES counter
control-flow equivalence remains a source-correspondence obligation. The host
factorization cap remains in mixed charged units. The seven-result checkpoint
remains 1 of 7.

## Explicit candidate scan and forged-byte mutation

The default Python `attack` and C# `Attack` now capture the three packets in
ordered loops, use the manual polynomial factorization route, and compare
candidate masks against the first packet with explicit short-circuit loops.
The candidate matching list preserves first-seen order and avoids the prior
set/LINQ filtering on the proof route. It appends each accepted root without a
second duplicate scan: `PolynomialWordRootReadout63.accepted_word_roots_nodup`
proves the checked factorizer's root list has no duplicate values. Python's
public `identify_key` keeps its set-based reference behavior by default;
`attack` explicitly selects the manual path. Python's default forged ciphertext
now copies the source bytes and flips only byte zero with `^= 0x80`, matching
C# and `GCM63ChosenByteMutation63.flipFirst`. Both languages retain their
original set/LINQ filtering and generator-style byte mutation as a separately
selectable reference route.

The focused Python suite now checks full attack parity in both routes: 24
factorization/manual-route tests pass, and the Python episode returns two
candidates, key `9e1b13854681f2f641daf1e1ecdc8563`, and an accepted fresh
packet. The C# episode runs its `Challenge63` guard, including the new
manual/reference parity comparison, and returns the same result. This closes
the candidate-filter and single-byte-mutation source discrepancy. Byte
framing, shared GCM control flow, and remaining factorizer source loops still
need a complete correspondence audit.

## Manual padding, length encoding, and GHASH order

The default Python and C# GCM proof routes now copy each partial block into
an explicit 16-byte zero-padded buffer, write both 64-bit bit lengths by
indexed shifts, and fold AAD blocks, ciphertext blocks, then the length block
in that order. The challenge-63 equation builder uses the same manual
padding/length route and indexes the aligned block lists directly. Each
language retains the earlier `ljust`/`to_bytes` or
`Array.Copy`/`BinaryPrimitives`/LINQ path as an explicit reference option.
The 2^61-byte length guard is applied before manual encoding.

Python route-parity tests cover 0, 1, 15, 16, 17 and 48 ciphertext bytes,
the admitted polynomial, and the maximum valid 64-bit bit length. Seven
directly relevant attack/NIST/boundary tests pass; the Python 8.63 entry
returns two candidates and an accepted fresh packet. The C# 8.63 episode
passes its manual/reference GCM and attack parity guard with the same key.
A broader selected Python run was interrupted during a slow later test, so
it is not counted as a pass. Manual AES counter control and the remaining
factorizer source loops still require the final correspondence review.

## Manual AES counter model

GCM63AesCounterModel63 now instantiates the deterministic stream with the
Lean AES-128 implementation. Its counter state contains the 12-byte nonce
followed by a big-endian four-byte counter. Counter 1 is the tag-mask block
J0; counters 2, 3 and 4 supply the three 16-byte ciphertext blocks. The
first-, second- and third-counter theorems confirm those exact offsets.
The authentication key is the field encoding of AES on the zero block,
and the tag mask is the encoding of AES on J0. The composed theorem
aes_chosen_capture_recovers_and_forges proves recovery and an accepted fresh
packet for this AES-instantiated capture model on the admitted message
shapes, with no probabilistic failure event.

Python gcm.py constructs nonce || 00000001, increments its big-endian low
32 bits before each manual AES call, and XORs the resulting stream with
plaintext. C# Gcm.cs constructs the same initial block, increments bytes
15 through 12 before encrypting the counter array, and XORs bytewise.
The pinned source review maps those loops to the Lean block-counter
formula for this three-block input. A complete operational proof of the
Python/C# loops and manual AES code against the Lean definitions remains
open, as does a uniform bit-work bound on host factorization. The seven
late-challenge result count remains 1 of 7.

## Full-tag receiver and manual AES parity

The Lean theorem `receiver_accepts_iff_authentic` models the manual
receiver's exact full-tag predicate: decrypt the submitted ciphertext with
CTR, reencrypt the resulting plaintext, compare the reconstructed ciphertext,
and compare the recomputed 16-byte tag. `ctr_roundtrip` removes the redundant
ciphertext comparison mathematically. `aes_chosen_forgery_accepted_by_receiver`
then applies that predicate to the actual checked attack's changed raw bytes
and full forged tag, while retaining true-key recovery and freshness. These
proofs depend only on standard Lean axioms under the 2 GiB compilation cap.

The pinned Python `authenticate(..., manual=True)` and C#
`Authenticate(..., manual: true)` both execute the same sequence and compare
all tag bytes. Their equality loops are reviewed as byte equality; no
constant-time execution claim is needed for this result. The Python/C#/Lean
forward AES S-box tables were independently compared at all 256 entries;
all match (SHA-256 `c2d8e5eed6cbebd8625fc18f81486a7733c04f9b0129ffbe974c68b90308b4f2`).
The source loops use 11 round keys, nine full rounds and a final round without
MixColumns, as in the Lean AES model. The same pinned GCM sources start CTR at
J0 = nonce || 00000001 and use counters 2, 3 and 4 for the 48-byte transcript.

The receiver theorem is a mathematical equality for the modeled manual route,
not a machine-checked operational equivalence theorem for Python or C#.
Focused host checks passed: Python 72 tests (86 deselected) covering manual
AES/GCM, nonce reuse, one-block recovery and GF128 polynomial behavior; the
C# `--gcm63-factor-check` runner passed. The full host factorization work
charge still mixes bit positions and list/control cells. It needs a justified
uniform cost convention before the 63 result can close; the checkpoint is
still 1 of 7.

## One AES transcript, all named route charges

`GCM63AesFullCostJoin63.captured_full_accounted_route` now uses one
AES-128 key, one 96-bit nonce and the actual chosen 9/48-byte captures.
It constructs the checked polynomial's nonzero witness, selects the true
GHASH key using the chosen one-block pair, and proves that the same charged
forge result is the packet accepted by the modeled full-tag receiver.
Freshness is part of the same theorem. Its result-preserving bounds are
2,544,555,801,310,450 mixed host units, 6,925,440 candidate-scan bit
positions, 44,220,672 one-block bit positions, and 1,153,792 forge bit
positions. The three downstream bit subtotals sum to 52,299,904.

This is the strongest current mathematical join. The mixed host figure
cannot be added to the downstream bit count as one bit-work total. Full
Python/C# factorizer-loop correspondence and a justified conversion for
list/control cells still prevent whole-result closure. This module and its
exact-name audit were compiled directly with Lean 4.35.0-rc3 at `-M 2048`;
they are not yet Lake default targets. Progress remains 1 of 7.

## Checked factorizer source-loop audit

The pinned Python and C# implementations use the same normalized dense
polynomial arithmetic: 128-bit polynomial-basis field multiplication,
Euclidean division and monic GCD, Yun square-free layers, cached 128-step
Frobenius DDF, eight cubic-residue EDF seeds, and the complete descending
bit-basis trace fallback. Both then apply Rabin irreducibility checks and
reconstruct the factor product before returning linear roots. The loop
bounds and accepted branches in the Lean checked trace correspond to
these stages on the admitted degree-four input. This is an algorithmic
source review, not a proof over either language's syntax or runtime.

Both hosts now expose a manual insertion-sort route for the square-free
multiplicity layers and final factor entries, while preserving the original
library sorting route by default. The manual route processes the source list
from tail to head and inserts before the first key that is not smaller,
matching PolynomialFinalSort63.sort and the checked square-free sort
order. It extracts linear roots from already sorted factors without a
second library sort. The Challenge 63 attacks select the manual route.
Python's differential tests cover structured factors and the actual
transcript; C#'s factor certificate check compares manual and library
outputs. Both full host runs recover the same two candidates and accepted
forgery with the manual route.

Both manual sort loops now have matched Lean insertion traces. The recursive square-free layer sort costs at most 45,056 charged bit positions, and the final factor sort at most 94,208, for one admitted-input sort subtotal of 139,264. This is an abstract bounded-operation account; the other factorizer and host costs still require a uniform source-to-bit-work join.

The Python `linear_roots` and C# `LinearRoots` routines also run `poly_mod`/`Mod` on every returned root. The checked factorization certificate already implies those remainders vanish; `PolynomialRootValidationBitWork63` proves this for the actual word-division route. `PolynomialCheckedRootValidationTrace63` models the source's early-exit branch and charges the repeated divisions, list visits and root projection. `GCM63ByteRootValidationJoin63` joins the accepted check to the raw-byte input without changing the returned blocks. Its extra charge is at most 1,220,644,356 bit positions on the three-block transcript. Other list/control operations and a uniform full-host bit-work cap remain open.

## Certificate budget guard alignment

The Python and C# factor certificates now reject a factor when
`multiplicity * degree > remaining_degree` after checking positive degree.
C# widens the multiplicity to `long` before multiplication; two positive
`int` factors fit in `long`, and an accepted product is at most the remaining
`int` degree before the later subtraction. Python integers are unbounded.
This implements the product predicate in
`PolynomialCertificateNoDivision63.entryCheckNoDiv`. Its theorem
`entry_check_no_div_eq` proves equivalence to the original quotient-form
formal predicate for every positive degree. The rebuilt Lean module and
exact-name audit pass at `-M 2048`; its dependencies are standard Lean axioms
only (`propext`, `Classical.choice`, `Quot.sound`). The earlier division
operation is therefore absent from the source route being priced.

Python factorization and manual-sort checks passed (16 tests), and the C#
`--gcm63-factor-check` passed with a large multiplicity/degree overflow
case. Both full 8.63 runs still found two candidates, recovered key
`9e1b13854681f2f641daf1e1ecdc8563`, and accepted the fresh packet.
Earlier proof receipts retain their source hashes as historical snapshots;
the pinned table above identifies the current reviewed source. This fixes
one source-to-cost discrepancy, but it does not supply the missing uniform
bit-work conversion or a complete operational refinement. Challenge 63
remains open; the seven-result checkpoint remains 1 of 7.

## Cubic exponent construction

The EDF code now builds `(2^(128*d) - 1)/3` by adding the alternating
bit values at positions `0, 2, ..., 128*d-2`. Python and C# both use this
division-free route. The Lean `build_pairs_eq_component` theorem proves the
constructed integer equals the original cubic exponent for every natural
`d`; `build_pairs_width` proves the partial values fit their accumulated
bit width. The source loops do at most 64*d iterations. Charging a bounded
shift, addition, and 32-bit loop control costs at most 270,848 bit positions
per construction when d <= 4.

`EdfCubicExponentBuildAggregate63.checked_build_charge_degree_four` sums
this charge over the actual selector split tree, at most three splits per
bucket and eight buckets across the checked degree-four pipeline. Its
whole-pipeline cap is 6,500,352 bit positions. The two modules and their
exact-name audits compile under Lean 4.35.0-rc3 with `-M 2048`; all
reported dependencies are standard Lean axioms only. Python's focused
factorization suite passed 22 tests; C#'s factor check passed; both full
8.63 runs still found two candidates and accepted the same fresh packet.
The cap was first checked separately and is now included in the unified
accounted host charge. Challenge 63 remains open pending source-loop review;
the seven-result checkpoint remains 1 of 7.

## Manual Rabin certificate target scans

The factor certificate now passes its manual-route setting to Rabin's
irreducibility test. Python and C# build prime divisors and target steps in
increasing list order. On the manual route they scan that list with an
explicit comparison and early exit at every Frobenius step. The default
reference route retains set/HashSet target membership. The same source
certificate and full challenge result were checked in both modes.

`RabinManualTargetScan63.manual_with_work_result` proves that this explicit
scan returns the existing checked Rabin result for every modulus and target
list. Its work trace counts visits on both successful and unsuccessful
scans and is at most the checked short-circuit round count times the target
list length. `PolynomialCertificateManualRabinScan63` lifts this result to
every accepted factor: total visits are at most `2*d^2`, so at most 32 for
the admitted degree-four input. At 32 bit positions per source integer
comparison, the accepted certificate's target scans cost at most 1,024 bit
positions. The two modules and their exact-name audits compile under Lean
4.35.0-rc3 with `-M 2048`, using standard Lean axioms only.

Python's 23 focused factorization/manual-sort tests passed; the C# factor
check passed. Both full 8.63 runs still found two candidates, recovered
`9e1b13854681f2f641daf1e1ecdc8563`, and accepted the fresh packet.
Native small-integer remainder/division in trial-prime discovery and other
remaining control/list operations still need a uniform whole-host account.
Challenge 63 remains open; the seven-result checkpoint remains 1 of 7.

## Uniform Rabin certificate-stage charge

`PolynomialCertificateUniformBitWork63` combines the checked Rabin field
charges with the trial-prime rounds/divisions, divisor and target-list appends,
exit guards, and the explicit short-circuit target scans. For an accepted
factorization of degree `d <= 4`, the first group has at most 92 charged
control/list operations and the target scans visit at most 32 entries. Charging
up to 1,024 bit positions per 32-bit control/list operation and 32 per target
comparison gives at most **95,232 bit positions of overhead** in addition to
the established Rabin field-operation cap. The theorem
`accepted_certificate_bit_charge_le_four` proves this composition; its
exact-name audit reports only standard Lean axioms under Lean 4.35.0-rc3 with
`-M 2048`.

This is a cost contract for those enumerated source operations on the admitted
degree-four route. It does not charge the outer factor-certificate checks,
other host factorizer work, or all Python/C# runtime machinery. The joined
challenge-63 host account still contains mixed units, and its source-loop
correspondence remains open. The seven-result checkpoint remains 1 of 7.

## Public postcondition bit-work join

`PolynomialPublicCertificateUniformBitWork63` now lifts the accepted Rabin
certificate bound through repeated schoolbook reconstruction and the final
canonical trim. It charges each reconstruction list-cell visit at a
conservative 1,024 bit positions, combines those visits with the already
checked field and zero-comparison bit charges, and proves a single
`postconditionBitCap(d)` for every accepted polynomial of degree `d <= 4`.
The checked result is the same public factorization postcondition used by the
host route. Lean 4.35.0-rc3 compiles the theorem and exact-name axiom audit
under `-M 2048`; only standard axioms occur.

This completes a uniform account for this *postcondition stage*, not for the
whole checked factorizer. The source-shaped host ledger still contains other
mixed categories and its complete source correspondence remains unproved.
Challenge 63 remains open; the seven-result checkpoint remains 1 of 7.

## Five-stage uniform bit subledger

`PolynomialCheckedUniformSubledger63` joins five of the thirteen terms in
the checked-route account under one bit-position convention: input monic
normalization, the covered square-free operations, distinct-degree field
work, distinct-degree source/output work, and the accepted public
postcondition. It charges source-shaped square-free and distinct-degree
list/control cells at 1,024 bit positions each while retaining their
separately proved field and listed-XOR bit charges. On the admitted degree-four
input, `partial_bit_charge_le` bounds their combined charge by
`partialBitCap(inputLength, degree)`. The exact-name audit compiles with
Lean 4.35.0-rc3, `-M 2048`, and standard axioms only.

This subledger covers the enumerated operations of those five terms; it does
not turn the other eight checked-route terms into bit charges, prove complete
Python/C# source-loop correspondence, or establish a practical whole-host
bound. In particular, selector/EDF aggregation, final sorting, host readout,
root validation, and outer certificate work still need a uniform join.
Challenge 63 remains open and the seven-result checkpoint remains 1 of 7.

## Admitted non-EDF uniform bit account

`PolynomialCheckedRouteHostBitWork63` extends the five-stage subledger with
the checked EDF selector, both manual insertion sorts, candidate-word readout,
linear-root list extraction, bounded certificate arithmetic, word-list
equality, and the outer trim/leading-word controls. It prices 128-bit list and
word operations at up to 1,024 bit positions and bounded 64-bit integer
arithmetic at up to 4,096 positions per abstract arithmetic unit. The
admitted chosen polynomial is nonempty, has six raw coefficients and degree
at most four. Lean proves its **accounted non-EDF** charge at most
`2,544,552,582,035,083` bit positions. The large value is a conservative
worst-case model dominated by the selector; it is not a measured runtime or
a claim of practical execution at that bound. The exact-name audit compiles
with Lean 4.35.0-rc3, `-M 2048`, and standard axioms only.

This covers twelve of the thirteen terms of the older checked-route ledger
under explicit bit-position conventions, sometimes with deliberate duplicate
charges. The cached-bucket EDF aggregation is the remaining ledger term.
The separately checked root-remainder validation charge must also be joined.
A complete Python/C# source-loop correspondence audit and a defensible
practical whole-route bound are still missing. Challenge 63 remains open;
the seven-result checkpoint remains 1 of 7.

## Whole accounted byte-route bit join

`PolynomialCheckedSourceEdfUniformBitWork63` now prices the cached-bucket EDF
tree without conflating list cells with quotient division bit work. The charge
is lifted through every DDF bucket and square-free layer. Its exact-name Lean
audit reports only standard axioms at `-M 2048`.

`PolynomialCheckedRouteUniformBitWork63` joins that EDF charge to the other
twelve checked-route terms and adds the separately proved cubic-exponent
builder charge at every admitted EDF split. On the chosen six-coefficient polynomial it proves
both the accepted manual factorization result and an accounted upper bound of
`2,544,558,742,900,363` bit positions. `GCM63ByteUniformAccountedWork63`
then adds raw-byte framing and the accepted root-remainder checks, preserves
the computed host candidates, and proves an accounted byte-route bound of
`2,544,559,966,253,199` bit positions for the admitted 9-byte AAD and two
48-byte transcripts. Both joins compile with Lean 4.35.0-rc3, `-M 2048`, and
standard axioms only.

These are conservative costs of specified source-shaped operations, not a
measurement of execution time. The worst-case selector bound dominates them.
The final AES capture/forge theorem has not yet been joined to this new
uniform charge on one transcript, and complete Python/C# source-loop
correspondence remains to be audited. Challenge 63 therefore remains open;
the seven-result checkpoint remains 1 of 7.

## One AES capture, receiver, and four-stage bit account

`GCM63ByteUniformAccountedWork63` derives its admission from the common CTR
first byte without assuming the packed block lists. `GCM63FourStageUniformCost63`
then joins that byte-route charge to the candidate-mask scan, one-block key
certificate and forge on the same fresh packet, with the actual first-byte
ciphertext mutation. The sum is at most `2,544,560,018,553,103` charged bit
positions. `GCM63AesUniformCostJoin63` instantiates the result with AES-128
counter capture and proves that the full-tag receiver accepts this same fresh
forged packet. The exact-name Lean 4.35.0-rc3 audits pass under `-M 2048`
and report only standard axioms.

This completes the stated mathematical composition for the admitted model.
The charge is an intentionally loose worst-case account of specified
source-shaped operations; the selector bound dominates it. A complete audit
of Python/C# manual control flow against those charged operations remains
before challenge 63 can be called a closed host result. The seven-result
checkpoint remains 1 of 7 until that audit is complete.

## Explicit factor gathering and root validation

The manual factor route now appends each EDF leaf with an explicit loop in
both hosts. Its final linear-root extraction copies the already ordered
roots in source order and checks each by polynomial remainder with an
explicit early-exit loop. The reference route keeps its sequence helpers.
These operations correspond to the existing checked factor-output and
`PolynomialCheckedRootValidationTrace63` /
`GCM63ByteRootValidationJoin63` result-preserving traces. The separate
root-validation cap remains 1,220,644,356 bit positions for up to four
returned roots on the admitted six-coefficient transcript.

Python's 23 focused factorization/manual-sort tests and the C# factor check
pass. Both full 8.63 runs still produce two candidates, recover
`9e1b13854681f2f641daf1e1ecdc8563`, and accept the fresh packet.
The trace's whole-host mixed ledger and unconverted control costs remain
open. The seven-result checkpoint remains 1 of 7.

## Current manual source route and remaining whole-work blocker (2026-12-03)

The Python proof route now uses an indexed byte-reversal loop for field/block
conversion, explicit square-free inseparable-layer scans, a bytewise 32-bit
counter increment, and an indexed CTR XOR loop. The original integer codecs
and formatting branches remain selectable references. The C# proof route now
uses explicit polynomial add/trim/monic/derivative/equality loops, manual
square-free recursion and list copies, packet block framing, candidate
membership, ciphertext copying, and per-block handwritten AES CTR. Its LINQ
sorts, set-like checks, and platform AES route remain as references. Both
languages still use the same normalized schoolbook/division/GCD, Yun,
Frobenius DDF, eight-seed/cubic EDF, trace fallback, Rabin certificate, and
linear-root validation structure described above.

Focused evidence: 93 Python tests passed (92 unrelated cases deselected),
including reference/manual field encoding, counter carry and wraparound,
AES-GCM parity, factorization, and the full 63 result. The C# factor
certificate check and 8.63 episode passed; the episode compares manual and
reference capture, tags, candidate lists, and the accepted fresh packet.
This supports algorithmic source correspondence on the tested route. It is
not a compiler or AST verification of either host language.

The checked `GCM63FourStageUniformCost63.fourStageBitCharge` is exactly the
sum of `byteUniformCharge`, `recoverCheckedWithBitWork`,
`recoverOneBlockWithFullWork`, and `forgeWithBitWork`. It does **not** charge
the manual AES key expansion, the three 48-byte captures, the two 16-byte
one-block captures, tag-mask derivation, or receiver recomputation. The
`GCM63AesUniformCostJoin63` theorem proves the AES-derived forged packet is
accepted, but its 2,544,560,018,553,103 cap still names only that four-stage
charge. The new C# per-block AES path also expands its key for each block.
Therefore the mathematical acceptance result stands, while a **whole-run
bit-work certificate remains open**. Closing 63 requires adding and proving
those AES/receiver/source-control charges or stating and accepting a narrower
post-capture cost claim explicitly. The seven-result checkpoint stays 1/7.

The shared Python `ghash` defaults to its efficient reference framing and
byte-conversion route for the large-packet episodes. Manual AES encryption
selects the manual GHASH route, and the Challenge 63 attacker passes its
`manual_controls` setting explicitly for candidate checks and both tag
computations. This keeps the proof route explicit without forcing the
bit-by-bit byte reversal across Challenge 65's multi-megabyte packets.
The focused 93-test Python selection and the 8.63 episode passed after this
routing correction. A prior 8.65 run was intentionally stopped after an
observed CPU-heavy regression; one corrected 8.65 run is in progress and
its result is not yet asserted here.

## Accepted admitted result and full source-call charge (2026-12-03)

`GCM63WholeRunWork63.source_call_counts` proves the source-shaped tree has
30 AES blocks, 26 GHASH blocks, 17 CTR blocks, 13 AES-output conversions and
six packet GHASH calls. The tree consists of three 48-byte captures, two
chosen one-block captures, the independent authentication-key check in
`solve`, and one full-tag receiver check. The manual AES block price includes
per-block key expansion; the GHASH price uses the checked 128-bit field
multiply. Fixed byte copying, guards and loop controls receive a separate
one-million-bit-position allowance. The extra charge is exactly 31,330,304
bit positions.

`aes_chosen_forgery_accepted_with_whole_run_charge` joins that charge to the
existing four-stage accepted-forgery theorem for **every** admitted AES key,
nonce and chosen messages. It proves the fresh full-tag packet is accepted
and the specified combined charge is at most 2,544,560,049,883,407 bit
positions. Its deterministic failure event is empty on the admission domain.
Lean 4.35.0-rc3 compiled the theorem and literal-name audit with `-M 2048`
and warnings as errors; the only axioms are `propext`, `Classical.choice`
and `Quot.sound`. Exact source hashes, call counts and focused Python/C#
checks are in `benchmarks/gcm63-whole-run-work63-proofs.json`.

This closes the challenge-63 admitted mathematical result and its
algorithmically audited manual Python/C# route. The bit-position charge is a
conservative operation account, not a wall-clock bound or an AST proof. The
separate challenge regression predicate and release/package audit remain
outside the theorem's stated attack-plus-receiver scope.
