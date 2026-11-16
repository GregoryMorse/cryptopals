# Set 4 D25: complete finite stream/leak composition

The D25 proof package passes. This is an input to S4-R1; the ordered Set 4
disposition and the complete 66-challenge ledger remain open.

`StreamEditEntry.lean` takes only a window/edit callback, a positive public
chunk cap and ciphertext. It proves complete plaintext recovery for every
byte stream and plaintext, including empty data and partial final chunks.
The zero-window adapter is derived from the complete edit result, with
explicit offset and length guards. Secret stream bytes occur in the server
interpretation and theorem, not the recovery program. The client makes at
most one callback per ciphertext byte, a finite conservative bound for
every positive chunk size. The same-position transformation theorem proves
the complete decrypted message: desired middle and unchanged outer parts.

`IVKeyEntry.lean` takes public ciphertext blocks and a plaintext-leak
callback. Sound leaks reveal the actual first/third decrypted blocks; a
padding-first validator must leak when a retained third-block byte is
non-ASCII. The theorem derives success of at least one of two observations
using a high-bit flip, and derives the complete returned key. It does not
assume that one observation succeeds. The two-query bound, preserved final
padding block and survival of the first three blocks after removing at
most 16 padding bytes are checked separately. This is the stated validator
contract, not a claim about an arbitrary service that suppresses all leaks.

The literal-name/standard-axiom query checks **29 names**, including **17
new theorems**. Six fresh source checks include the query and the three
reused elementary source files; all use internal and Windows Job limits of
2048 MiB. The largest final Job peak is **887.473 MiB**. Failed development
sources, compiler diagnostics, source snapshots and measured caps are
retained. No native protocol runner was executed or changed.

Receipt: `docs/benchmarks/challenge-set4-d25-entry-math-proofs.json`.
Reproduction: `python -X utf8 outputs/research/mathematics/checkpoint_challenge_set4_d25.py verify`.
Next: D29's actual public-state hash-extension candidate and finite search;
then D31's public-length timing adapters and full conditional failure union.
