# Challenge 65 source correspondence and remaining gate

Updated 2026-12-01. This is an algorithmic review of the Python and C#
implementations against the checked Lean mathematics. It is not a proof of
either language's syntax or standard library. F20-T4 and F20 remain open.

## Pinned host source

The hashes are SHA-256 after CRLF-to-LF normalization.

| Source | Hash |
| --- | --- |
| `Python/Set8/Solution8_65.py` | `65713f4a7f1f1402f48753cbdb87e9adcf78b69b748204b8eb98183cffc8aea5` |
| `CSharp/Set8/Solution8_65.cs` | `c31d1b83461b829e6d4186dfcbfe1a099ebb8b1cecbc3aa4dbe89a4821d0a97e` |
| `Python/Set8/Solution8_64.py` | `8a61970a314f40eb8368ea9baf1756d26402b68268b5241dc16ba425143b31d3` |
| `CSharp/Set8/Solution8_64.cs` | `9ec5eb9f6f4965afe155a0f669a09fc1debd5f04707e11cfcd5e474e3fe6cc65` |
| `Python/Set8/binary_matrix.py` | `4796f0bf1500e0380de74aadde55e3f64ba4c6fe339f65f087a3982cfe5184f0` |
| `CSharp/Set8/BinaryMatrix.cs` | `312bd9d6b8113b754881752b89979b2429dbd49dff1c1e3005d3fa3977db0b0e` |

## Exact mathematical route

1. Both hosts issue a baseline ciphertext of `16 * 2^17 - 8` bytes, append
   eight bytes, and keep its nonce, associated data and truncated tag. The
   old/new length-block difference is the bit-model coefficient
   `blockToField 0x1FFFFC0`. `GCM65AffineJoin65` proves the complete
   Python/C# byte-length difference for every authentication word under the
   explicit eight-byte half-block and sixteen-byte full-block premises.
   `GCM65BaselineDecomposition65.source_baseline_chunks` now derives those
   premises from any ciphertext of the exact source length. It proves that
   the old and extended byte loops feed identical data blocks to GHASH.
   `source_byte_length_difference` gives the length delta directly for both
   literal encoders without a caller-supplied split.
   `GCM65ByteCodec65` proves that the 16-byte network-order packer and its
   byte extractor are two-sided inverses. `GCM65ByteSourceCodec65` proves
   that both literal host byte encoders equal field encoding of the packed
   block for every 16-byte array. `GCM65BlockListVector65` preserves the
   order and contents of the complete packet block list when converting it
   to the finite byte array. `GCM65SourcePacketConstruct65` constructs that
   array from every source-length ciphertext and proves its literal block
   list equals the padded ciphertext plus the new length block.
   `GCM65SourceObservation65` then proves that the two source-length byte
   observations equal the affine model, both finite controllers recover a
   valid selection, both bad-event sets are empty and each uses at most
   16,646,020 observations. This is a theorem about the encoded byte loop;
   the packet-array join below supplies its literal baseline witness.
2. Python `nullspace([], 128)` and C#'s 128 one-hot candidates span all
   input words. Their 17-by-128 dependency rows give a 2,176 by 2,176
   system. `GCM65PackedFullRank` proves that its homogeneous kernel is
   trivial. `PackedAffineUnique65` proves that the manual packed solver has
   one bounded answer for the length target; every other solution equals it.
   The host solver checks full rank, zero nullity and every returned equation.
3. The hosts' `difference` arrays XOR the variable edit map with the fixed
   length map. The first 17 rows must vanish by `affine_forced_rows`; the
   remaining 15 projected-tag coordinates need not vanish. The hosts submit
   the complete changed packet and use its actual authentication response.
   `GCM65ByteObservationJoin65` identifies both byte residuals with the
   full 128-bit affine residual for every key and edit under the block-length
   premises. Its finite two-branch controller checks the remaining visible
   coordinates and proves a zero bad-event set and at most 16,646,020
   observations. Affine rejection is a permitted, proved branch.
   `GCM65PacketAffineJoin65.packet_affine_field_join` additionally proves,
   for every authentication word and edit, that the GHASH of the full
   byte-mutated extended packet differs from the original packet by exactly
   this 128-bit affine residual. It covers both literal byte encoders. Its
   explicit alignment premises equate the supplied baseline byte blocks to
   the encoded extended packet. `GCM65SourcePacketJoin65` now supplies those
   premises from the exact source ciphertext and literal packet block list.
   Its affine GHASH result holds for both byte encoders without a caller
   alignment premise. The practical cost of every source loop and packet
   authentication remains part of F20-T4.
4. On the same victim, both hosts call the Challenge 64 recovery routine,
   form a changed full-length packet with its retained edit, require an
   independent successful packet check, and return the accepted affine
   packet if it passed or the accepted fallback packet otherwise. The
   Challenge 64 source correspondence and checked retained-edit theorem
   supply the fallback result. Each host counts one affine and one final
   packet query in addition to the fallback controller's observations.

The affine tweak must also be nonzero in each challenge predicate. The core
certificate `GCM65LengthDeltaBitWitness.length_delta_basis_bit` shows that
input basis bit 7 gives output bit 0 equal to one for the stated length
coefficient. `GCM65AffineNonzero65` joins that bit to `lengthTarget`, proves
the packed map of tweak zero is zero, and concludes `affineTweak != 0` from
the solver's checked equation. Its three exact names compiled under rc3 with
only standard Lean axioms. The fresh packet is independently different
because its byte length changes.

## Homogeneous solver and checker source correspondence

The pinned Python `solve_affine` and C# `BinaryMatrix.Solve` use the same
finite algorithm modeled by `PackedAffineController` and
`PackedAffineKernel`: mask the coefficient row and append the RHS bit; discard
zero rows while keeping one-hot source-row provenance; inspect columns in
ascending order; choose the first row with that bit at or below the current
pivot; swap; XOR the pivot into every other row with that bit; then construct
one kernel vector per free column from the resulting pivot rows. The source
returns the pivot columns, rows, provenance, free columns and vectors that
its checker immediately consumes. In homogeneous calls the RHS is zero;
`PackedAffineHomogeneousCertificate.zero_source_eq` proves the packed source
row equals its bounded coefficient row exactly.

| Source checker condition | Lean finite check |
| --- | --- |
| Rank plus vector count equals width; rows, vectors, pivot rows and masks fit their widths | `BinaryKernelCertificate.check` dimension and range guards |
| Pivot and free columns are in range and distinct | Typed `Fin` fields and the two `Nodup` guards |
| Low-bit loop XORs each provenance-selected source row and matches the reported pivot row | `BinaryProvenanceReplay.recompute_lowbit` and the provenance equality in `check` |
| Pivot-row bits and basis-vector free bits form identity minors | The two one-hot minor guards in `check` |
| Every vector is orthogonal to every original equation | Manual fixed-width dot guard in `check` |

Python's `low.bit_length() - 1` is the selected trailing-zero index by
`GCM64SelectedEffect.lowbit_size_sub_one`; C# uses `BigInteger.TrailingZeroCount`
for the same bounded nonzero mask. The fast checker uses `int.bit_count` or
`BitOperations.PopCount`, whose library implementation is outside the proof.
Both hosts now expose a `manual_dot`/`manualDot` checker route using fixed-width
shift-and-mask arithmetic, the operation formalized by `manualPackedDot`.
The normal challenge retains the fast route. Python's exhaustive small-system
solver checks and its new fast/manual checker comparison passed (four targeted
tests, including a non-kernel rejection). C# compiled with zero warnings and its `--gcm64-boundaries-check`
fixture, which runs both checker routes on all small systems, passed. These
finite tests support the pinned algorithmic source review; they are not a
proof of Python or C# language semantics. The Lean all-prefix theorem proves
the modeled generated certificate is accepted on every bounded input, while
the pinned source review maps the host loops to that model.
Later chronological proof notes retain their original wording about pending
source correspondence. This section records its current pinned review status;
the total work and complete host-result joins remain open.

## Work and evidence

`GCM65TwoSolveVisitCap65.two_solves_visit_cap` specializes the checked
`PackedAffineWork.complete_visit_bound` to the actual homogeneous and affine
2,176-row by 2,176-column systems. Each has at most 14,215,808 counted
mathematical loop visits; together they have at most 28,431,616. This bound
does not count the hosts' row construction, provenance certificate, manual
dot checks, field multiplication, packet authentication or the bit cost of
arbitrary-precision integers. A complete practical bit-work bound covering
those operations and both host loop shapes is still required for F20-T4.

`GCM65LowbitWork65` proves a source-shaped low-bit clearing loop has exactly
one iteration per selected bit and at most the selector width. Thus all
2,176 full-rank provenance masks require at most 4,734,976 row replays.
The fallback oracle computes at most one uncached delta per observation;
even counting every one of its 16,646,018 observations as a cache miss gives
at most 36,221,735,168 selected-bit iterations. This uses the existing
`GCM64SelectedEffect` low-bit/host-index identity and remains a visit count.
The possible repeated rank checks after accepted observations, large-int
operation costs and complete packet work still need a joined bound.
`GCM65OracleCacheWork65` charges the victim's initial 2,176-by-128 linear
effect evaluation and a conservative manual 256-entry reference cache. It
overcharges every Boolean query as a cache miss. The Python route uses the
checked low-bit iteration count; the C# route uses the checked 2,176-step
shift exhaustion theorem. Including initialization, their respective caps
are 338,605,362,869,504 and 102,149,875,692,800 charged bit positions.
The finite recovery theorem supplies the 16,646,018-query bound when the
supplied delta list is the actual controller query trace. Its eleven-name
rc3 audit passed at `-M 2048` with only standard Lean axioms. The
host/controller trace equality and platform dictionary internals are outside
this reference-cache model; F20-T4 remains open. Receipt:
`benchmarks/gcm65-oracle-cache-work65-proofs.json`.

`GCM65ControllerQueryTrace65` now constructs the finite controller's scan,
terminal and recursive query-tweak list and takes consecutive XORs to obtain
the cache delta list. Its nine checked theorems prove that this computed list
has exactly `recover observe`'s query count. The two oracle bit-position caps
above therefore apply to the model's own generated delta list without a
separately supplied trace-length premise. This remains a mathematical trace;
exact Python/C# host-loop correspondence and the full F20-T4 cost join remain
open. Receipt: `benchmarks/gcm65-controller-query-trace65-proofs.json`.

`GCM65RankDescent65` now models the Python/C# `independent_rows`/
`Independent` loop with a mutable pivot basis. It proves a same-leading-bit
XOR strictly lowers the row, a surviving row enters an unoccupied pivot,
and a full rank pass over 128-bit rows uses at most 128 pivot visits per
input row. For a list of callback inputs, its aggregate theorem gives
at most 545,456,783,360 pivot visits under explicit premises of at most
16,646,020 callbacks and at most 256 rows per callback. The host's
`improves_rank` callback runs only after an accepted observation; its input
combines at most 128 known rows with at most 128 difference rows. The Lean
aggregate theorem does not itself prove the host-to-controller callback
count or charge big-integer XOR/bit-length work. Those joins remain in F20-T4.

`GCM65FallbackKnowledgeRankWork65` separately counts the ordinary
`independent_rows`/`Independent` calls outside the accepted-query callback.
Both hosts make one loop-condition pass per round plus a terminal pass, one
normalization and one post-update pass per round, and one pass each during
final-key resolution and returned-rank extraction: `3*rounds + 3` passes.
At most 32 new 128-bit rows enter `knowledge` per round. Under these
source-count and row-width premises, the checked mutable-basis model
charges all ordinary passes at most 102,473,662,464 bit positions for
at most 127 rounds. This includes a four-primitive 128-bit allowance per
pivot visit and one 128-bit preparation allowance per input row. A direct
host trace and dictionary/list allocation costs remain outside the theorem.

`GCM65CallbackWork65` now models the source's Boolean query trace: a rank
callback is eligible only after an accepted response. Every accepted tweak
can assemble at most 2,176 selected map bits across 128 rows, or 278,528
row XORs. Under the checked 16,646,020-observation cap and explicit
128-bit-row/256-row rank-check premises, the complete accepted-callback
subtotal is at most 4,636,382,658,560 map-row XORs and
663,275,448,565,760 charged XOR bit positions including rank reduction.
The theorem counts at most one rank check per accepted response. The host
condition is visible in `_accepted_tweak`/`AcceptedTweak`; a direct
host-to-trace refinement and non-XOR operation charges remain open.

`GCM65PacketWork65` charges the manual 128-bit GHASH recurrence 128 bit
positions for its state XOR plus the existing 98,560-bit-position bound
for each field multiplication. `GCM65SourcePacketWorkJoin65` identifies
the counted result with the already verified source GHASH model and proves
that both literal Python/C# byte-block encodings of the extended packet
contain exactly 131,073 GHASH blocks, including the length block. Thus
either route costs at most 12,935,332,224 charged bit positions per full
GHASH. Seven full GHASH calls cost at most 90,547,325,568 under explicit
call-count and block-count premises. The seven-call count comes from the
two packet creations, baseline admission, affine check, fallback check,
and two final challenge audits. Cached fallback queries do not perform
full packet GHASH. AES/CTR, source call-count refinement, the other packet
layouts, byte conversion, matrix construction and solver bit operations
remain outside this GHASH subtotal.

`GCM65MapBuildCost65` and `GCM65MapBuildSourceJoin65` now count the actual
cached Frobenius and editable-bit map construction. They prove that each
counted field multiplication returns the existing source column, including
the exact `inputBitWord` shift. Across one cached 2,176-map construction
and both affine length-map builds, the 280,960 field multiplications cost
at most 27,691,417,600 charged bit positions. The C# column-to-row loops
perform exactly 35,684,352 output-bit tests; the Python low-bit loops visit
at most that many set bits. The extra affine map is counted because the
independent challenge audit constructs it again. The visit bound does not
yet charge Python/C# row ORs, shifts, allocations or arbitrary-precision
operations; those costs and the final total-work join remain open.

`GCM65DependencyWork65` counts all 17 × 128 source-shaped dependency
equations. Its counted equation has the same coefficients as the existing
manual shifted-dot proof route and performs exactly 606,076,928 iterations
of the 128-bit parity loop over its 2,176-variable matrix. The source-shaped
charge uses seven 128-bit primitives per parity iteration and two
2,176-bit primitives per coefficient pack. It gives exactly
563,651,543,040 charged bit positions for the manual route. The fast
popcount route, array allocation and index management are outside this
fixed-width model.

`GCM65FallbackDependencyWork65` extends that same manual construction charge
to the entire Challenge 64 recovery called by Challenge 65. In each round,
the preferred forced-prefix system has at most 31 tag rows and the second
attempt has 16. Each attempt can build a full 32-row residual system once
for progress-window fallback and once for certification. Thus at most
`31 + 16 + 4*32 = 175` output-row/candidate combinations occur per round.
For at most 127 rank-increasing rounds and at most 128 candidate directions
in each round, the checked source-shaped charge is at most
736,891,502,592,000 bit positions. The theorem links its generic charge
back to the exact 17-by-128 affine matrix charge. Two further checked joins
discharge its count premises: the packed 128-column solver gives at most
128 nullspace candidates for any admitted round matrix, and the finite
controller gives at most 127 rounds. The final theorem is uniform in the
round matrices and Boolean observation function. A host-to-controller
trace and the solver, certificate, signature and rank costs of these
rounds remain to be composed.

`GCM65SolverBitWork65` charges the source-shaped solver loop categories
separately: input preparation, pivot-column visits, pivot search, row sweep,
inconsistency rejection, particular extraction, free-column scan and
nullspace inner steps. Each word primitive is charged at the larger of the
augmented-row width and the number of source equations, so provenance masks
are fully covered. For the two affine solves this width is 2,177 bits;
the checked inequality gives at most 309,478,140,160
charged bit positions across both solves from the existing 28,431,616-visit
cap. This is a fixed-width bit-position model, not an arbitrary-precision
runtime bound. The category-to-host-loop correspondence is documented by
the source comments, but no Lean theorem parses either host language.
`GCM65ProvenanceBitWork65` separately bounds the 2,176-row certificate
replay by 10,303,307,776 XOR bit positions. Other certificate checks,
array management and the complete host-to-cost join remain in F20-T4.

`GCM65FallbackSolveWork65` applies the generic complete packed-solver
visit theorem and the source-loop charge to every homogeneous solve in
the fallback. Each round can attempt the preferred forced prefix and then
the 16-row route; the first has at most `31*128 = 3968` equations. Provenance
masks may therefore have 3,968 bits, wider than the 2,177-bit augmented
rows. Two possible solves across at most 127 rounds have a checked
110,957,515,407,360-bit-position source-shaped cap. The controller join
derives the preferred-prefix bound from the host formula and removes the
round and candidate-count premises using the existing controller and
rank-nullity theorems. This covers the two source solve calls per round,
not the separate basis certificate, signature construction, rank passes
or host-to-controller trace.
For a nonempty basis of at most 128 vectors, the checked source preferred
prefix `min(31, 2176 // basis_size - 1)` lies between 16 and 31. Its
search-window dimension `33 - forced` is therefore at most 17; the second
source attempt also uses 16 forced bits. A further rank-nullity theorem
derives at least two candidates from any active 128-column solver state
with rank below 127, so the active-round window theorem needs only that
rank condition. This bound is required before charging the explicit-span
fallback and signature loops.

`GCM64PackedSignatureSpan.packedVisitWork_le_65535` bounds the total number
of old-span elements visited by at most 16 XOR-image expansions. The
source-shaped `GCM65ExplicitSpanWork65.expandedValues` models the early return
before expansion at the target width, including exhausted input. Its checked
length theorem, combined with the at-most-17 window, removes the expansion
count as an assumption. Across at most 127 rounds and two attempts per round,
`source_span_xor_bit_work_le` gives 34,090,782,720 bit-position units for
XOR-image visits at a maximum 2,048-bit residual signature width. The theorem
does not charge construction of those signatures, set membership/hash work,
or the certification loops; the full F20-T4 join remains open.
`source_span_xor_bit_work_from_recovery` now substitutes the actual preferred
and fixed source widths. Given the active-rank premise for each recovery round,
the existing packed-solver rank-nullity and controller round cap discharge
the width and round premises of that XOR-image bound.

`GCM65FallbackSignatureVisits65` separately models the two nested source
signature loops. At most 2,176 nullspace basis vectors and at most
`(32 - forced) * candidateCount <= 2,048` residual rows give at most
4,456,448 dot calls per attempt. Its recovery theorem derives the candidate
bound from packed-solver rank-nullity and the 127-round cap from the finite
controller. Across two attempts per round it bounds 1,131,937,792 dot calls,
or 2,463,096,635,392 GF(2) coordinate-product visits for a 2,176-coordinate
manual dot. This is a mathematical visit count. It does not bound the runtime
cost of Python big-integer shifts, C# `BigInteger` conversion, or library
`bit_count`/`PopCount`, and does not charge signature packing or certification.
The theorem's active-rank premise and the host-to-model trace remain explicit.

`GCM64RecoveryTrace.runInputs` now records the active input rows of the
finite controller. Lean proves its length equals the controller's round count,
including a failed scan as one round, and proves every recorded input has
between 2 and 128 candidates. `GCM65TracedFallbackVisits65` substitutes those
actual controller counts into the span and residual-signature visit theorems.
Those two controller-level bounds therefore no longer require arbitrary
per-round matrices or an externally supplied active-rank premise. The
correspondence between each recorded abstract input and the Python/C#
`knowledge`/nullspace state remains part of the full host refinement.
`GCM64PackedCandidateCountBridge` proves that the finite controller count
equals the packed affine solver's nullspace basis length on the same
128-column row system, by equality of their exact row-map ranks. The traced
fallback theorem now records this equality at every active round. The
remaining correspondence is the identification of those mathematical rows
with the mutable Python/C# `knowledge` arrays after each accepted packet.
That identification is by kernel, not list equality: the hosts retain raw
appended rows while the controller canonicalizes. The checked
`GCM64KnowledgeKernelBridge.shared_actions_preserve_knowledge` and
`shared_actions_preserve_candidate_count` cover arbitrary shared accepted
suffix sequences. `GCM64HostSuffixRowEquality` now proves that the visible
host `MapForTweak` rows equal the controller's `assembledRow` values, that
the complete appended suffix lists agree, and that the raw/canonical kernel
invariant holds after every shared literal host update. The outstanding
source join must show that the host's chosen levels and edits satisfy the
controller action premises.
`GCM64ParametricRecovery` now proves correctness, the 127-round and
16,646,018-query caps, and an empty mathematical bad event for any certified
window-selection policy. `GCM64ParametricRecoveryTrace` records that policy's
own active inputs, including a failed scan as one round. The checked
`GCM65ParametricFallbackVisits65` substitutes those inputs into the existing
span, residual-signature, and certificate visit caps. These components no
longer assume the host chooses Lean's deterministic window or that arbitrary
per-round matrices have active rank. The source selector's certificate
correspondence and the remaining work categories still prevent F20-T4
acceptance.

`GCM65FallbackCertificateVisits65` accounts for the two large-integer dot
loops in `_certify_progress_window`/`CertifyProgressWindow`. The forced
equations and recomputed residual rows together cover exactly 32 output rows
per candidate, yielding at most 69,632 dot calls per attempt and 17,686,528
across two attempts and 127 rounds. The field-word signature loop contributes
at most 8,843,264 further 128-coordinate dots. The `MapForTweak` source loop
visits at most 2,176 selected variables and XORs 128 field rows for each of
at most 17 window tweaks; the checked aggregate is 153,943,539,712 XOR bit
positions. These bounds derive widths and candidate counts from the active
round controller premise. These certificate-loop bounds exclude the rank
solve charged below, packing, big-integer shift costs, and the complete host
trace.

`GCM65SignatureRankWork65` now charges the final residual-signature rank
check separately for the two host implementations. C# calls the packed
`BinaryMatrix.Solve` on at most 17 rows of at most 2,048 bits; the checked
source-shaped charge is at most 43,747,317,930 bit positions per attempt,
or 11,111,818,754,220 over two attempts in 127 rounds. The
`GCM65SignatureRankSourceJoin65` theorem derives those dimensions from the
actual preferred/fixed source prefixes and candidate-count bounds. Python
uses the highest-pivot `independent_rows` loop: strict pivot descent gives
at most 2,048 visits per row, yielding at most 285,247,488 bit positions per
attempt and 72,452,861,952 overall. The checked
`GCM65PythonSignatureSourceJoin65` proves that every literal source-generated
signature fits its residual coordinate count and applies the per-attempt
rank-work cap given the source proposal's length and residual-dimension
bounds. These are conservative manual bit-position charges;
managed big-integer allocation, signature packing, set membership/hash work,
and the complete host-to-cost join remain open. The rank-work modules and their
exact-name audits compiled under Lean 4.35.0-rc3 at `-M 2048`; only
`propext`, `Classical.choice`, and `Quot.sound` appear. The Python source join
and its exact-name audit pass under the same Lean version and memory cap.

`GCM65AESPacketWork65` records the unchanged packet call tree for a complete
`challenge65`/`Challenge65` check. Both hosts create two packets, run at most
five full `authenticate`/`Authenticate` checks, and read the authentication
key separately three times. Their current authentication helper decrypts
with CTR and encrypts again, so each check costs **two CTR passes**. Every
short/full ciphertext has 131,072 CTR blocks; the source-shaped call list
therefore has at most 1,572,881 AES block encryptions and twelve CTR passes.
The manual AES round/key-schedule loop charge is at most 1,048,576 bit
positions per block, even with Python's per-block key expansion and an
overcharged full scan for every S-box read. Combined with the checked
seven-GHASH bound and explicit counter, byte conversion, tag and length
charges, the packet arithmetic subtotal is at most 1,748,000,000,000 bit
positions. The theorem takes the seven GHASH lists and their block limits
as premises; the source call tree above is reviewed, not parsed by Lean.
`GCM65PacketCallJoin65` now discharges those two packet-list premises for a
source-shaped list with one short ciphertext and at most six full ciphertexts.
Its chunk-loop theorem proves every admitted full ciphertext emits exactly
131,072 data blocks; the short packet uses the checked eight-byte baseline
split. Both append one length block, giving at most seven GHASH lists of
exactly 131,073 field words. The resulting 1,748,000,000,000 bit-position
cap applies to either Python or C# byte encoder. The specialized theorem
constructs the six full-call positions from the public full baseline, affine
packet, fallback packet, and selected final packet on either acceptance
branch. The nine-name audit compiled
under Lean 4.35.0-rc3 at `-M 2048` and reported only `propext`,
`Classical.choice`, and `Quot.sound`. Exact ciphertext lengths and the
host call-tree correspondence remain explicit source correspondence
premises; this does not charge allocation or the separate recovery work.
Exact names and source hashes are in
`benchmarks/gcm65-packet-call-join65-proofs.json`.
`GCM65ByteEditLength65` then removes the separate affine and fallback
ciphertext-length premises from this packet-cost route. For each of the 17
source edit groups and 16 bytes, it proves the calculated byte index is
inside a full packet. A source-shaped list update preserves byte count at
every intermediate write. Appending eight zero bytes to the short public
packet produces the full length, and editing either that extension or the
public full baseline preserves it. The resulting packet-cost theorem needs
only the two public baseline lengths and applies on either affine-acceptance
branch. Its position-list proof counts all 272 byte writes and includes every
group/byte pair. The nine-name audit compiled under rc3 at `-M 2048` with only the
three standard axioms. The functional write loop is an algorithmic model of
the Python/C# in-place byte loops; source-level correspondence and memory
allocation are outside this theorem. Receipt:
`benchmarks/gcm65-byte-edit-length65-proofs.json`.
The default platform AES implementation is an efficient alternative; its
library runtime is not part of this manual bit-work certificate. Host
allocation and the non-packet recovery work remain outside the subtotal.

- Lean 4.35.0-rc3 compiled the new finite bit witness at `-M 2048`; its
  exact-name audit reported only `propext` and `Quot.sound`. Receipt:
  `benchmarks/gcm65-length-delta-bit-witness.json`.
- The larger nonzero join and exact-name audit also compiled at `-M 2048`;
  all three declarations reported only `propext`, `Classical.choice` and
  `Quot.sound`. Receipt: `benchmarks/gcm65-affine-nonzero65-proofs.json`.
  The pinned Mathlib source required the deterministic rc3 compatibility
  correction in `scripts/repair_mathlib_typetags_rc3.py`: removal of an
  unused deprecated alias that names a nonexistent generated instance.
  The correction is hash-checked and included in this proof's provenance;
  a future fresh build must apply it before compiling this closure.
- The three exact two-solve visit-cap declarations compiled and audited at
  `-M 2048` with only standard Lean axioms. Receipt:
  `benchmarks/gcm65-two-solve-visit-cap65-proofs.json`.
- Five exact low-bit count and aggregate visit-cap declarations compiled and
  audited at `-M 2048` with only standard Lean axioms. Receipt:
  `benchmarks/gcm65-lowbit-work65-proofs.json`.
- `GCM65RankDescent65.lean` and its exact-name audit compiled under rc3 at
  `-M 2048`. The rank-pass and batch visit-cap theorems depend only on
  `propext`, `Classical.choice`, and `Quot.sound`.
- `GCM65FallbackKnowledgeRankWork65.lean` and its five-name audit compiled
  under rc3 at `-M 2048`; only standard Lean axioms appear. The theorem
  keeps the source pass-count and row-length conditions explicit.
- `GCM65CallbackWork65.lean` and its four-name audit compiled under rc3 at
  `-M 2048`. The accepted-only callback trace, map-row XOR count and joint
  XOR bit-position cap depend only on standard Lean axioms.
- `GCM65PacketWork65.lean`, `GCM65SourcePacketWorkJoin65.lean`, and their
  exact-name audit compiled under rc3 at `-M 2048`. The source-packet join
  uses the existing baseline decomposition, avoiding a larger import that
  exhausted the 2 GiB limit. All five audited declarations depend only on
  standard Lean axioms.
- `GCM65MapBuildCost65.lean`, `GCM65MapBuildSourceJoin65.lean`, and their
  exact-name audit compiled under rc3 at `-M 2048`. Thirteen exact
  declarations include both full-challenge map-cost and transpose-count
  theorems; only standard Lean axioms appear.
- `GCM65DependencyWork65.lean`, `GCM65SolverBitWork65.lean`, and
  `GCM65ProvenanceBitWork65.lean` compiled and passed separate exact-name
  audits at `-M 2048`, with only standard Lean axioms. An initial combined
  import exceeded 2 GiB; the source-shaped solver charge avoids unfolding
  the concrete matrix and keeps its theorem within the preferred cap.
- `GCM65AESPacketWork65.lean` and its seven-name audit compiled under rc3 at
  `-M 2048`; the exact call-count and auxiliary-cost arithmetic use no
  axioms, and the composed packet theorem uses only standard Lean axioms.
- `GCM65FallbackDependencyWork65.lean` and its three-name audit compiled at
  `-M 2048`; all dependencies are standard Lean axioms. The generic charge
  specializes exactly to the already checked affine dependency charge.
- `GCM65FallbackDependencyRankJoin65.lean` and
  `GCM65FallbackDependencyControllerJoin65.lean` compiled and passed their
  exact-name audits at `-M 2048`. The combined theorem takes no round-count
  or candidate-count premise. The rank-join audit also checks the active
  solver's at-least-two-candidates lemma. Only standard Lean axioms appear.
- `GCM65FallbackSolveWork65.lean` and
  `GCM65FallbackSolveControllerJoin65.lean` compiled and passed their
  exact-name audits at `-M 2048`; all dependencies are standard Lean
  axioms. The generic theorem covers arbitrary packed input rows. The
  controller-join audit also checks the preferred-prefix lower bound and
  17-dimensional window cap.
- The exact packet/affine join and baseline-witness declarations compiled
  under rc3 and `AuditGCM65PacketAffineJoin65.lean` reported only `propext`,
  `Classical.choice`, and `Quot.sound`. This import-heavy module needed
  `-M 4096`; `-M 2048` terminated during elaboration. It is a partial
  F20-T4 result. The later source packet construction below removes its
  alignment premise; the complete practical bit-work bound is outstanding.
- The source-length ciphertext split, old/new chunk equality and direct
  Python/C# byte-loop length identities compiled at `-M 2048` under rc3.
  `AuditGCM65BaselineDecomposition65.lean` checks their exact names and axiom
  sets. The later packet-array theorem completes alignment; practical work
  remains open.
- `AuditGCM65SourceObservation65.lean` checks the source-length residual,
  controller and empty-bad-event theorems under rc3 at `-M 2048`.
- `AuditGCM65ByteCodec65.lean` and `AuditGCM65ByteSourceCodec65.lean` check
  the two-sided byte/word conversion and both literal host encoder identities
  under rc3.
- `AuditGCM65SourcePacketJoin65.lean` checks the exact list/vector bridge,
  source packet construction and complete source-byte affine GHASH join.
  This removes the packet-alignment assumption from the mathematical route.
  The host's complete practical bit-work bound remains open.
- `GCM64SourceRankCertificate.lean` and its seven-name audit compile under
  Lean 4.35.0-rc3 at `-M 2048`, using only `propext`, `Classical.choice`, and
  `Quot.sound`. The Python highest-pivot independent-row count and C# packed
  affine rank are proved equal to the complete-controller rank for the same
  signature list. The corresponding source checks therefore supply the rank
  component of `Valid` when the stated length, nonzero/bounded-tweak, and
  forced-zero premises hold. The next theorem identifies the checked
  signature inputs; selector return remains a separate obligation.
- `GCM64SourceSignatureGeneral.lean` and its four-name audit compile under
  Lean 4.35.0-rc3 at `-M 2048`, using only standard Lean axioms. The literal
  row-by-row residual signature and its list are equal to the packed Lean
  signature for every allowed forced prefix. Each host's explicit comparison
  of its optimized effect signature against that row-by-row signature now
  supplies the input identity needed by the rank bridge. Selector branch
  admission and guaranteed return remain to be joined.
- `GCM64SourceEarlyReturn.lean` and its four-name audit compile under rc3 at
  `-M 2048`, using only standard Lean axioms. The source-shaped early-return
  scan is the first 17 choices of the paired greedy selector; under the
  complete packed nullspace certificate it returns 17 and agrees with
  `GCM64SourceWindow.returnedWindow`. This closes the fallback scan's
  mathematical exhaustion event under its stated certificate premises.
  The concrete host solver outputs and runtime validation still need to be
  connected to those premises.
- `GCM64PairedRankCertificate.lean` and `GCM64SourceWindowCertificate.lean`
  compile at `-M 2048`; their joint fifteen-name audit reports only
  `propext`, `Classical.choice`, and `Quot.sound`. The source's selected
  tweak/signature pairs have full indexed rank. Under the checked packed
  nullspace-basis premises, the fixed-16 early-return proposal satisfies
  every field of `GCM64OptimizedSelection.Valid`, including nonzero bounded
  tweaks, forced equations, and residual rank. This closes the fallback's
  mathematical validator and exhaustion conditions. Matching the concrete
  Python/C# solver's returned basis and certificate checks to those premises
  remains a source correspondence obligation.
- `PackedAffineBasisFreeMinor.lean` and `GCM64PackedSolverFallback.lean`
  compile at `-M 2048`; their six-name audit reports only `propext`,
  `Classical.choice`, and `Quot.sound`. The computed packed affine solver
  output has the one-hot free-column minor, bounded basis vectors, forced-row
  annihilation, and exact rank-nullity. These discharge the prior basis
  premises and prove a `Valid` fixed-16 fallback for every active candidate
  state. The remaining source correspondence is to show that Python/C#
  `solve_affine`/`BinaryMatrix.Solve` and their certificate checks produce the
  modeled packed result; the complete practical work composition remains open.
- `GCM64CheckedFallback.lean` compiles at `-M 2048`; its exact-name audit
  reports only `propext`, `Classical.choice`, and `Quot.sound`. For any basis
  accepted by `BinaryKernelCertificate.check`, the fixed-16 source-shaped
  proposal is `Valid`. The checker derives actual row rank from checked
  provenance and both one-hot minors, so this route need not trust a solver's
  claimed rank or exact pivot choices. The concrete Python/C# checker loops
  still need a source correspondence proof, and their generated outputs must
  be matched to the accepted mathematical certificate before this proves no
  host rejection event.
- `BinaryComputedPivotCertificate.lean` proves that the computed full-row
  reducer's pivot rows, source-row provenance masks, and pivot minor satisfy
  the finite certificate's pivot checks. `GCM64ComputedBasisCertificate.lean`
  combines those computed pivots with the homogeneous affine solver's
  generated free-column basis. The two reducers' ranks agree by their existing
  exact-rank theorems, so no pivot-choice equality is assumed. The resulting
  finite `BinaryKernelCertificate.check` returns true for every candidate
  list, without an acceptance hypothesis. Both modules compile under Lean
  4.35.0-rc3 at `-M 2048`; the five-name audit reports only `propext`,
  `Classical.choice`, and `Quot.sound`. The literal Python/C# checker loops
  and solver-output bytes still need source correspondence, and the complete
  host bit-work bound remains open.
- `PackedAffineProvenance.lean` replays the partial-column affine solver's
  actual row operations against its generated source-row masks. The generic
  `PackedAffineHomogeneousCertificate.check_generated` theorem proves the
  **same solver's own** pivot rows, pivot columns, provenance, free columns,
  and kernel vectors pass `BinaryKernelCertificate.check` on every bounded
  homogeneous matrix. `GCM64AllPrefixBasisCertificate` proves the source's
  preferred and fixed forced-prefix matrices meet that bound for every
  candidate list. Its seven-name exact audit compiles at `-M 2048` under
  Lean 4.35.0-rc3 with only `propext`, `Classical.choice`, and `Quot.sound`.
  Thus neither modeled prefix can fail at the mathematical certificate
  check, even though the Python checker lies outside the selector's retry
  handler. The pinned source review above maps the concrete Python/C# loops
  to these operations; the theorem does not parse either source language.
- Full Python `challenge65()` returned `True`. A separate Python main run
  reported 17 forced rows, rejected affine packet, successful fallback and
  recovered key `9e1b13854681f2f641daf1e1ecdc8563`.
- Full C# `8.65` exited successfully; its runner first verified the
  challenge predicate, then printed the same rows, branch and recovered key.

No full F20 or ordered round receipt is claimed. The next closure action is
one practical bit-work bound covering matrix construction, both packed solves,
accepted-query rank checks, byte edits and packet authentication, followed by
the final host-result and exact-source Lean audits. The local cache has the
dependency objects; the compatibility correction is explicit source
provenance, not a mathematical assumption.

## Current 65 checkpoint (2026-12-03)

The Python 8.65 main episode completed after the shared GCM reference-path
performance correction: 17 forced rows, affine query rejected, accepted
fallback packet and recovered key
`9e1b13854681f2f641daf1e1ecdc8563`. Its output predates only the
subsequent manual length-encoder selection in this file. The actual old and
new length blocks and their field difference match the reference encoder;
C# compiles with zero warnings after making the same selection. The
separate C# 8.65 rerun was stopped as optional after the unchanged 65 route
had already consumed several minutes; no new C# 8.65 pass is claimed.

The mathematical two-branch observation and accepted-packet residual are
already checked, including the affine-rejection branch. The still-open
whole-result work gate is one source-correspondent sum that includes the
fallback's signature construction, certificate replay, dictionary/cache
membership, rank callbacks, both packed solves, matrix builds, packet
creation/verification and host allocation/control. The component caps above
cannot be called a complete host work cap merely by adding them; several
categories and the actual source query/callback trace relation remain open.

## Certified-policy query/callback trace (2026-12-03)

`GCM65ParametricControllerQueryTrace65` proves that the exact query list
for **any** certified-window recovery policy has the controller's query
count. Its consecutive XOR list is the cache-delta trace, removing the
previous fixed-selector restriction from the oracle cost theorem.
`GCM65ParametricCallbackTrace65` filters accepted answers on that same
trace and indexes rank-callback inputs by occurrence; repeated tweaks may
therefore have different accumulated knowledge. Both hosts invoke the
rank callback only after acceptance. At an active round their canonical
knowledge has fewer than 127 rows and they append at most 16 residual
rows, so the existing 256-row, 128-bit per-row cap is conservative.

`GCM65ParametricQueryCallbackJoin65` combines the two charges on this one
trace. The checked caps are **1,001,880,811,435,264 bit positions** for
Python and **765,425,324,258,560** for C#. All three modules and their
exact-name audits pass with Lean 4.35.0-rc3, `-M 2048`, and only standard
Lean axioms. The hashes and theorem names are in
`benchmarks/gcm65-parametric-query-callback-join65-proofs.json`.

This closes the selector-independent mathematical query/callback subtotal.
It does **not** close F20-T4: the source selector still needs a complete
host-to-policy trace refinement, and the remaining packet, matrix, solver,
certificate, signature, allocation and control charges need one whole-run
join. The seven-result mathematical count stays 2/7.

## Manual 256-entry cache proof route (2026-12-03)

Both `TruncatedTagOracle` implementations now accept an optional manual-cache
setting; the dictionary remains the default. Challenge 65's victim forwards
that setting so the full route can be selected in either language. The manual
route scans up to 256 `(delta, effect)` pairs, reuses a hit including zero
effects, and clears before inserting a miss when already full.

`GCM65ManualCacheSemantics65.empty_run_correct` proves, for **every** finite
query sequence and effect function, that linear lookup and eviction return
exactly the uncached effects and keep the cache at most 256 entries. The
Lean 4.35.0-rc3 compile and five-name axiom audit passed with `-M 2048`;
only standard Lean axioms occur. The prior selected-effect linearity proof
justifies the host's consecutive-XOR recurrence.

The focused Python test passed across 257 distinct deltas, eviction, hits,
and invalid-input rejection. The C# `--gcm64-cache-check` fixture built
and passed against a full 2^17-block packet, including the same eviction
boundary. This verifies manual/fast parity locally; no full manual-cache
16-million-query recovery run is claimed. The exact source hashes and test
summary are pinned in
`benchmarks/gcm65-manual-cache-semantics65-proofs.json`.

This removes the missing source route for the reference-cache semantics.
The source-to-certified-policy trace and whole-run work join remain open;
challenge 65 remains the third item in the seven-result queue.

## First-window Gray query trace (2026-12-03)

`GCM65SourceFirstWindowTrace65.source_scan_queries_eq` proves that, for every
validated window of width at most 17, the source-shaped running Gray XOR and
the finite controller emit the same ordered first-window tweak list and stop
on the same modeled accept/rank test. `source_scan_queries_count` gives the
exact controller query count. The existing `scan_correct` theorem ensures
that, under its correct-observation and retained-key premises, this first
window finds an accepted rank-advancing tweak; the host's later strided
starts are then unreachable on that mathematical route. The four-name
Lean 4.35.0-rc3 audit passed at `-M 2048` with standard axioms only. Hashes
and theorem names are in
`benchmarks/gcm65-source-first-window-trace65-proofs.json`.

The remaining host refinement is specific: prove that the Python/C#
preferred-or-fixed selector produces the validated window on every active
state, and that its mutable `knowledge` rank callback equals the modeled
`improves` predicate. Then compose the remaining source costs into one
whole-run bound. This receipt does not raise the seven-result count above
2/7.

## Total preferred-or-fixed policy (2026-12-03)

`GCM65SourceChooser65` models the source's preferred proposal followed by
the 16-row computed fallback. An arbitrary preferred proposal is selected
only when the finite mathematical validator accepts it; otherwise the
previously checked `solver_fallback_valid` supplies a valid window for
every active state. The instantiated recovery theorem returns the actual
authentication word under a correct observation law, uses at most
16,646,018 fallback queries and records an equal-length query trace. Six
exact-name Lean 4.35.0-rc3 audits passed at `-M 2048` with standard axioms.
The receipt is `benchmarks/gcm65-source-chooser65-proofs.json`.

This removes an abstract **mathematical** selector-totality premise. The
literal Python/C# preferred/fixed selector and its rank callback still
need a host-to-policy refinement, using the existing source-check-to-`Valid`
and host-suffix-row theorems. The remaining work categories still require
a whole-run composition. Thus challenge 65 remains open at 2/7.

## Raw-host rank callback and query trace (2026-12-03)

`GCM65HostRankCallbackJoin65` proves that a raw host knowledge list and a
canonical controller list with the same equation kernel have the same
128-column rank. Appending the literal source map suffix for a tweak
preserves that relation, so both before and after ranks agree. The
source-shaped `Independent` callback therefore equals the mathematical
`improves` predicate. Combined with the running Gray accumulator, its
first-window Boolean tests and ordered query list equal the controller's.
`host_scan_after_actions_eq_controller` removes the kernel premise after
**any shared accepted-action prefix** starting at empty knowledge. Six
exact-name Lean 4.35.0-rc3 axiom audits pass under `-M 2048`, with only
standard axioms. The receipt is
`benchmarks/gcm65-host-rank-callback-join65-proofs.json`.

The remaining host trace step is the literal preferred/fixed selector's
check and action correspondence to the checked `GCM65SourceChooser65`
policy. The full source operation account, including allocation/control,
still needs one joined bound; challenge 65 remains open at 2/7.

## Selector and action source review (2026-12-03)

The literal Python and C# selectors were reviewed against the total
preferred-or-fixed `WindowChoice` policy. Both try the preferred prefix,
then the distinct fixed 16-row prefix. The homogeneous solver and its
generated certificate run before the retry block; the checked generated
certificate theorem discharges that exceptional path. The source's fast
pivot selector either returns independent residual signatures or invokes
the explicit-span selector. Its length, nonzero/bounded tweak, forced-row,
recomputed-signature and rank checks imply mathematical `Valid` by the
existing Python/C# source-check theorems. The fixed route has a checked
17-element first-independent window on every active candidate state.

The new host-rank theorem identifies the callback result for raw knowledge
with `improves` for canonical knowledge after any shared accepted-action
prefix. The first-window Gray theorem identifies the exact query sequence.
`scan_correct` gives an accepted rank-increasing result in that first window
under the correct-observation law. Thus the literal loops refine the
certified policy at the algorithmic source-review level; no compiler or
source-language AST equivalence is claimed. Eleven focused Python selector
tests passed, and the C# boundary-window fixture passed. The line-level
review steps, evidence and pinned hashes are in
`benchmarks/gcm65-selector-source-review.json`.

**Remaining F20-T4 gate:** one complete source-correspondent bit-work
account for the entire 65 route. The accepted-packet and empty-failure
mathematics, selector, cache, first-window trace and rank callback are
checked. The separate cost components still need a genuine whole-run
composition including signature/certificate bit operations, solver and
packet calls, array/set operations and bounded host control. The count
stays 2/7 until that theorem and audit pass.

## Whole mathematical result and specified source work (2026-12-03)

The F20-T4 mathematical work gate is now checked. `GCM65ResidualLoopWork65`
charges manual residual dots, certificate dots, map XORs and explicit-span
expansion on one certified-policy trace. `GCM65FastWindowWork65` adds the
previously omitted variable-effect construction, selected-basis XORs and
highest-pivot reductions. `GCM65HomogeneousCertificateWork65` charges the
source's generated-basis certificate after **each** packed solve, including
provenance replay, both one-hot minors and vector/equation dots. The original
affine attempt has one further certificate call. `GCM65ManualSpanReference65`
proves a list-only XOR-span route has exactly the finite-set membership law;
its list has at most 65,536 entries before early return. Python and C# now
provide matching manual-list variants alongside their fast set variants.
Three focused Python parity cases and the C# fallback fixture passed.

`GCM65FallbackWholeWork65.fallback_bit_units_cap` joins the fallback's
matrix builds, two solves, residual and fast-window work, basis certificates,
manual span lookup, C# signature-rank upper bound and source control on a
**single** chosen-policy trace. Its cap is 1,285,000,000,000,000 specified
bit-position operations. The C# rank upper bound also covers the cheaper
Python highest-pivot route. `GCM65WholeBitWork65.whole_bit_work_cap` adds the
same-trace oracle/cache and rank callbacks, initial affine work, complete
manual packet/AES/GHASH calls, map build/transpose, ordinary rank passes,
initial certificate and provenance. The total is at most
**2,300,000,000,000,000 specified bit-position operations** for either host
under the checked source dimensions. The fixed-width manual charge is a
conservative operation account, not measured CPU time or a bound on managed
runtime internals. The source mapping is algorithmic and line-reviewed; it
is not an AST/compiler equivalence proof.

The final exact-name audit imports the whole-work theorem together with
`GCM65SourceObservation65.source_recovers_both` and
`source_bad_events_empty`. For every admitted 128-bit authentication word,
both byte observation laws return a valid selection and have an **empty**
wrong-or-missing mathematical event. Its failure probability is therefore
zero, within the 2^-128 engineering target. All three declarations compile
under Lean 4.35.0-rc3 with `-M 2048` and warning-as-error, using only the
standard `propext`, `Classical.choice` and `Quot.sound` axioms. The exact
source hashes, theorem names, premises and focused host checks are in
`benchmarks/gcm65-whole-bit-work65-proofs.json`.

This closes the Challenge 65 **mathematical whole result**. Ordered release
still depends on the earlier F19 entry and the cross-challenge packaging
checks; neither changes the completed F20 mathematics.
