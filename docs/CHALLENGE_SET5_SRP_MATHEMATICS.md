# F04: complete verifier and dictionary mathematics for 36-38

The literal-name/standard-axiom audit checks **54 names**, including **11
new theorems**. Both fresh sources pass under 2048 MiB internal and Windows
Job limits; largest final Job peak **867.586 MiB**. Exact-hash arithmetic,
manual SHA-256/HMAC, encoding and dictionary source checks are reused from
the accepted P8 scope. Failed development source and diagnostics are retained.

| Challenge | Complete mathematical claim | Domain and interpretation |
| --- | --- | --- |
| 36 | The actual constructed SHA-256/HMAC proof bytes agree; the first exact proof is accepted, attempts are consumed and replay is rejected. Integer encoding round-trips. | Positive modulus and the displayed honest transcript construction from finite salt/password bytes. This is functional transcript correctness, not a proof of security or a probability law for independently generated malformed parameters. |
| 37 | Every supplied multiple of the modulus yields the known zero secret and actual manual proof bytes, while strict validation rejects that public value. | Positive server exponent; the admitted native modulus is positive. No password or true verifier is a recovery input. |
| 38 | The complete finite dictionary result contains every matching supplied word, contains the true supplied password, is nonempty when it is present, and has size at most the supplied list. | The true password is in the dictionary and the captured tag is the displayed client transcript. Colliding/equivalent passwords are retained; unique head readout has an explicit uniqueness premise. |

The dictionary client uses public observations, supplied words and its own
chosen parameters. The true password occurs only in completeness theorems.
Each word requires one transcript comparison. The certified modular work
per word is at most
`2 * (log2(passwordExponent(salt, word)) + log2(u) + log2(bob) + 3)`;
the complete dictionary work is bounded by the sum of these finite prices.
This counts modular multiplications, excluding hash/comparison bit cost.
Hashing and serialization are the actual manual finite constructions,
not assumed collision-free functions.

All three complete mathematical failure events are empty on their displayed
domains, hence have zero failure under any law supported there. No statistical
calibration, randomized retry or uncounted fallback is introduced. Input
generation/admission, string-to-byte correspondence, service/runtime state
and native profile execution stay explicit release work. No arbitrary
physical-population guarantee or unconditional singleton identification is
claimed. No native protocol source was changed or executed.

Source receipt: `docs/benchmarks/challenge-set5-srp-entry-math-proofs.json`.
Ordered receipt: `docs/benchmarks/challenge-finish-f04.json`.
Verify: `python -X utf8 outputs/research/mathematics/checkpoint_challenge_finish_f04.py verify`.
Next F05/39-40: modular inverses, RSA admission, exact CRT and root readout.
