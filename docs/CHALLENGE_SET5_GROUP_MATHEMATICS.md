# F03: complete group mathematics for challenges 33-35

The source/name audit checks **63 declarations**, including **34 new
theorems**. All three fresh sources pass with internal and Windows Job
limits of 2048 MiB; largest final Job peak **887.203 MiB**. The four unchanged
P6 arithmetic sources are reused at exact hashes. Failed development source,
diagnostics and snapshots are retained. No native protocol was changed or run.

The counted square-and-multiply function returns exactly the existing
manual modular-power result. For any natural exponent it uses at most
`2 * (log2(exponent) + 1)` modular multiplications. The complete four-power
exchange uses at most `4 * (log2(alice) + log2(bob) + 2)`. These are arithmetic
operation bounds, not bit-complexity claims about arbitrary-size integers.

| Challenge | Complete mathematical result | Domain and limits |
| --- | --- | --- |
| 33 | Both shared values and any deterministic derivation agree; counted values and finite work match the actual halving algorithm. | Positive modulus and natural exponents; correctness needs no prime, generator-order or random-exponent assumption. |
| 34 | Both injected-modulus powers are zero, the known readout gives matching derivations, and strict peer validation rejects the injected modulus. | Both exponents are positive. The zero-exponent boundary is proved explicitly and is not silently included in the zero-secret claim. |
| 35 | Exact complete candidate set for zero/one/minus-one generator residues; at most two candidates. Two public observations for the same negotiated generator determine the exact shared value, including zero exponents and all parity cases. Every accepted readout has compatible exponent witnesses; malformed and unsupported inputs are rejected. | Modulus greater than two; supported generator residue. No prime assumption is needed. |

One-sided negotiation is kept distinct: when the observed peer value uses
the injected generator but the other original public value does not, the
candidate set is still complete. It is not silently promoted to a unique
shared value. The forced-public-one leg has its own exact derivation theorem.
Choosing a unique plaintext from ambiguous candidate keys requires its
separate observation/verification meaning; successful padding alone is not
asserted to identify the true key. Packet/runtime correspondence remains in
the native handoff, with no unconditional full-protocol claim here.

All three complete mathematical bad events are empty on their displayed
domains, including wrong/absent readout where an exact result is claimed,
candidate omission and work-bound failures. Thus any probability law
supported on those domains has zero mathematical failure, below `2^-128`.
No statistical calibration, randomized retry or uncounted fallback occurs.

Source receipt: `docs/benchmarks/challenge-set5-group-entry-math-proofs.json`.
Ordered component: `docs/benchmarks/challenge-finish-f03.json`.
Verify with `python -X utf8 outputs/research/mathematics/checkpoint_challenge_finish_f03.py verify`.
The next mathematical frontier is Challenge 36/F04. Full Set 5, the 66-row
gate, and the final fresh publication remain open.
