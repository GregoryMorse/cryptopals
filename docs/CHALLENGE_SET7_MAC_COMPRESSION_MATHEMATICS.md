# Challenge mathematics 49–51

This checkpoint is mathematical only. Challenges 47–48 are deferred at the
user's request; their rows remain open. The new proofs compose the accepted
P14 CBC-MAC algebra and P15 compression results for rows 49, 50, and 51.

## 49: both message constructions

`CBCMACMessageEntry` uses the handwritten AES-128 function. A block is exactly
16 bytes. `bytes_length`, `aligned_prefix_padding`, and `first_block_frame`
connect complete block sequences to byte messages with PKCS#7 padding. The
tail-block parameter represents the padded tail, not a successful guess or a
MAC outcome. This domain includes arbitrary tails and a full padding block
when the tail is already aligned.

`variable_iv_message` constructs the compensated IV and proves the whole tag
equation. `replacement_changes_message` proves distinctness when the first
blocks differ. `fixed_iv_message` includes the victim's entire padded message
as data, constructs the bridge from its observed tag, then pads once at the
new message end. `no_bad_message49` excludes either a framing error or tag
error for both constructions. `counted_mac_exact` counts exactly one AES call
per processed block, including blocks that were originally padding.

The algebraic admission is an arbitrary AES key, an exact observed victim
tag, and a block view of the padded tail. Application account parsing and
authorization policies are separate native/protocol work. These theorems do
not assign probabilities to unrelated physical or service failures.

## 50: chosen-prefix collision

`chosen_prefix_message` constructs the bridge from the computed chosen-prefix
tag and the original first block. It proves the full raw-byte framing and
whole-message tag equality for arbitrary original tails and aligned chosen
prefixes. `no_bad_chosen_prefix` excludes both errors. Construction is
deterministic; no nonce-search or collision trial is needed for this known-key
construction. The accepted `CBCMACConcrete50` proofs check the published
original, visible replacement prefix, bridge bytes, and final AES tag.
JavaScript interpretation is outside this mathematical checkpoint.

## 51: complete compression readout and costs

`CompressionReadoutEntry.countedRun` executes the existing manual minimum
collector on every extension. It counts every visited candidate, including
losers and ties. A candidate's complete alignment profile is cached for that
visit; counts refer to profile probes and collector visits, not CPU cycles or
a literal AST model. `counted_run_exact` proves value agreement with the
existing beam loop and exact candidate accounting. The full costs are bounded
by `length * cap * alphabet.length` candidate visits and, for the cached length
profiles, `length * cap * alphabet.length * alignments.length` probes.

`complete_manual_readout` proves reconstruction from the initial empty prefix
under the explicit `UniqueNext` score-separation domain. It requires a positive
beam cap, a duplicate-free alphabet containing every target byte, and a
nonempty target. `length_channel_readout` instantiates that admission with
the handwritten compressor's actual stream or padded CBC length profiles and
proves manual/reference score routes agree. It does not assert that arbitrary
secrets or arbitrary request assemblers have an informative compression signal.

Ties are handled explicitly. `tie_rank_sound` reuses the exact first-occurrence
rank rule; `complete_tied_readout` allows ties only when the complete finite
score/rank certificate passes and the terminal beam is a singleton. These are
displayed conditional score-domain admissions. They do not infer success from
an unchecked expected answer. The client loop receives only scores and public
size/alphabet/cap data; the target occurs in its correctness statement.

For the retained 44-byte instance, the accepted `CompressionFinalRecovery`
source proofs discharge the signal premise through the actual compressor
suffix calculations. `official_instance_complete` composes that exact
reconstruction with a conservative **1,487,200-probe** cap, for both channels.
This finite instance is supporting evidence alongside the general domain
theorem, rather than its replacement.

## Probability and acceptance

On each displayed deterministic domain, the entire wrong-or-no-result event
is empty: no calibration, probabilistic trial, rejection sampler, or fallback
is used. The finite run length and candidate/probe caps exclude exhaustion
under these configurations. Consequently the failure probability is zero,
hence at most 2^-128, for any probability measure supported on the admitted
domain. No outside-domain or physical-population guarantee is claimed.

The source/name/standard-axiom receipt is
`docs/benchmarks/challenge-set7-mac-compression-entry-math-proofs.json`.
Its reproducible check is `python -X utf8 scripts/check_mac_compression_entry.py verify`.
The separate challenge-row receipt records these three later rows without
accepting 47–48 or advancing the contiguous prefix past 46. A fresh combined
release build remains a later gate.
