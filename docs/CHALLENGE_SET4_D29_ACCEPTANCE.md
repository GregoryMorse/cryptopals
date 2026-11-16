# Set 4 D29: complete public-state continuation and finite search

**F01/D29 is checked.** The client constructs actual payload/tag pairs from
public digest state, message, chosen suffix and a finite list of guessed
key lengths. Its only oracle is a Boolean verifier. Secret keys and the
true length occur in correctness theorems, not in the client inputs.

For both manual SHA-1 and MD4, the existing compression/byte-continuation
theorem proves that the constructed true-length candidate is accepted.
Finite-search completeness then derives a returned result whenever the
true length is in the supplied range. Every returned pair is one of the
constructed candidates, is accepted by the verifier and has a payload
different from the original message. The result does not assume uniqueness
of the accepted guessed length; collisions or equivalent guesses cause
no gap. Empty suffixes, empty candidate lists, repeated guesses and all
rejected candidates are covered.

The tag uses the correct endian length field and the processed length
including glue padding. The guessed processed length is block aligned.
Payload length lies between `message.length + suffix.length + 9` and
`message.length + suffix.length + 72`. Verifier calls are at most the
number of guesses. Even if every candidate is constructed eagerly, total
continuation compression calls are at most
`guesses.length * ((suffix.length + 72) / 64)`. This count excludes the
verifier's private work and obtaining the original public tag.

The fresh literal-name/standard-axiom query checks **51 names**, including
**20 new theorems**. Both new source checks pass at 2048 MiB internal and
Windows Job caps; the largest final Job peak is **872.762 MiB**. Four
unchanged compression/hash/continuation source checks are reused at exact
hashes from the accepted paper receipt. They have an internal 2048 MiB
limit; they are not relabelled as fresh Job-measured checks. Development
failures and snapshots are retained.

Challenge 28's claim remains functional manual hashing/prefix-MAC
construction. Known-answer tests do not establish collision resistance or
unforgeability. No native source changed or executed. This proof receipt
does not yet accept the full ordered 25-32 component.

Receipt: `docs/benchmarks/challenge-set4-d29-entry-math-proofs.json`.
Reproduce with `python -X utf8 outputs/research/mathematics/checkpoint_challenge_set4_d29.py verify`.
Next: F02/D31's public-length timing adapters and complete noisy failure
union, followed by the full Set 4 source/name and eight-row disposition.
