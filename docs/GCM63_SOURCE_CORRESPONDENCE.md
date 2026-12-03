# Challenge 63 source correspondence

Status: partial. This is an algorithmic review of pinned Python/C# source,
not AST-level verification or a whole-challenge work certificate. The checked
Lean route is in GCM63ByteFullCostJoin63 and GCM63ChosenByteMutation63.

## Pinned source

All hashes are SHA-256 after CRLF-to-LF normalization.

| Source | Hash |
| --- | --- |
| Python/Set8/Solution8_63.py | 956eaf3a9563c381e2bad15a1319e2078ccd4ae9127f5e53f4a0f95fa1356226 |
| CSharp/Set8/Solution8_63.cs | d75105b8b630f0c804a7135b357faf03f7dad6e6a18e53464ddd2d166b2726eb |
| Python/Set8/gcm.py | 73e33b139a632c8c19a9bc2766d00605e07646417e3714a49f3cbf45cf0e0dd1 |
| CSharp/Set8/Gcm.cs | 233e3760c3ef6edb14408d23a6cedb4b293c1ea70ea81619fc0917c2f1d8ec64 |
| Python/Set8/gf128.py | f626f6f4618bf92adcb8bb63d74ec40923f8f5a6720b85cce4a0e25f5bb550a9 |
| CSharp/Set8/Gf128.cs | 055a030b890d4193ae463c05a5f731e818229ec8b920d1264ac890bd6f79a1bb |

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

One cost correspondence is still concrete: Python `factor_polynomial` uses
`sorted`, and C# `FactorPolynomial` uses `OrderBy`/`ThenBy`, while
`PolynomialFinalSortWork63` charges a manual insertion sort. Their keys
order by degree followed by the coefficient sequence; C#'s fixed-width
canonical hex string has the same order as Python's numeric tuple and the
Lean numeric key. Result ordering therefore matches, but the source
library sort's work is not bounded by the insertion-sort trace. Python
`linear_roots` and C# `LinearRoots` also use library ordering. A manual
source route checked alongside the library route, or a separately justified
finite library-sort bound for at most four factors, is needed before the
uniform host bit-work claim. The seven-result count stays 1/7.
