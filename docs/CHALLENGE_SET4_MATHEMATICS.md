# Challenges 25-32: complete mathematical dispositions

The [159-name source receipt](CHALLENGE_SET4_ENTRY_ACCEPTANCE.md) supplies
the eight ordered rows and their full failure events. It adds 65 theorems;
the accepted entry receipt union is 645 distinct names and 109 sources.
This is not R11's fresh combined publication.

| Challenge | Complete mathematical claim | Required domain |
| --- | --- | --- |
| 25 | All bytes recovered through finite chunked zero-edit observations; at most ciphertext-length queries. | Positive chunk cap and the stated edit semantics; every offset/count stays inside the ciphertext. |
| 26 | Chosen equal-length middle bytes decrypt exactly; both outer parts are preserved. | Known chosen middle and its public position; equal desired length and the same CTR stream. |
| 27 | At most two observations derive the returned IV/key; success follows from the high-bit alternative. | IV equals key, retained five-block tail has valid padding, and the padding-first validator obeys the displayed sound leak/completeness contract. |
| 28 | Manual SHA-1 prefix-MAC construction and padded-byte framing satisfy the algorithmic equations. | Finite byte inputs and the standard encoded 64-bit length convention; no unforgeability or collision-resistance claim. |
| 29 | Actual SHA-1 payload/tag construction, accepted new returned message and complete finite guessed-length search. | Correct observed public state, exact Boolean verifier and true length inside the finite range; uniqueness of the accepted guessed length is not required. |
| 30 | The same complete construction/search for little-endian MD4. | The analogous public-state/verifier/in-range domain, including empty suffixes and multiple accepted guesses. |
| 31 | Cached 256-score rows and a public 20-byte loop recover the complete verified tag in the ideal model; 5121-query bound. | Positive exact prefix delay, the stated ideal timing law and exact verifier. |
| 32 | The actual public-length callback decision has the complete sampler/score/rejection whole-event bound at most `2^-128`; 10496001-query cap. | Measurable independent source words with the explicit finite-uniform laws, 1025 paired samples, one pass, 20-byte tag, exact verifier and the stated virtual timing/noise interpretation. |

Seven deterministic whole events are empty on their admitted domains.
The eighth is a genuine measure-valued union; it is not labelled empty.
Every row records wrong/no-answer, true rejection, calibration rejection,
exhaustion and fallback dispositions. No calibration or extra uncounted
fallback is present in the selected noisy configuration. Source-word
rejection and bad-score events each have a strict `2^-129` allocation.

The 65-sample/two-pass noisy reference configuration remains available;
its 2662402-query cap is not presented as the engineering guarantee.
The existing statistical entry is recorded with its manual flag enabled
for the proof route. Native profile execution, runtime correspondence and
physical timing/noise laws remain separate release work. The deterministic
seeded fixture is not asserted to instantiate IID uniform source words,
and its expensive unchanged transcript is reused under the approved
algorithmic proof route. No native protocol source was changed or run.

Internal Lean caps remain 2048 MiB. The elementary D31 checks use a justified
3072 MiB Job envelope; the measure-theory checks use 4096 MiB after retained
lower-cap failures. The largest final peak is 4081.750 MiB. Earlier D25/D29
checks remain within 2048 MiB. Sources, failures, snapshots and measurements
are retained. Protected delegated hashes remain unchanged.

Ordered receipt: `docs/benchmarks/challenge-prefix-25-32.json`.
Verify with `python -X utf8 outputs/research/mathematics/checkpoint_challenge_prefix_25_32.py verify`.
The ordered frontier after acceptance is Challenge 33; complete 1-66,
complexity, errata and fresh-release gates remain open.
