# Complete public-input parity mathematics: challenge 46

The client receives only the public modulus/exponent/ciphertext, a finite
query budget and a Boolean oracle callback. It does not receive the secret
message, private exponent, correct interval or a successful final candidate.
The private key and message appear only in the oracle contract and proof.

`ParityReadoutEntry.queryRun` computes each next ciphertext by multiplication
with the manual modular power of 2, consumes the returned bit, updates exact
integer numerator/denominator bounds and increments the query count. The
source correspondence theorem derives the complete state from the existing
exact parity model for every query. The oracle values are derived from the
computed Euclidean RSA exponent, not supplied as desired plaintext bits.

The final ceiling `(lower + denominator - 1) / denominator` is proved inside
the retained interval. Its width is less than one integer when the denominator
exceeds the modulus, so this computed value equals the message. Public
re-encryption verifies the returned integer. The theorem does not merely
assume that a caller-supplied candidate belongs to the final interval.

The default finite query budget is `modulus.size + 1`. Lean proves the
denominator is sufficient and the actual client makes exactly this many
oracle queries. Consequently wrong output, no output, guard rejection and
finite exhaustion are all absent on the displayed domain; no independence
or random-bit law is required for the oracle transcript.

The domain is a product of distinct admitted primes, odd modulus, exponent
coprime to the totient, canonical message integer and a correct Boolean RSA
parity oracle. It includes zero messages and nonunits. It does not assert an
operating-system/runtime or faulty-physical-oracle failure law, nor charge
an independent fresh-key generator as if it were part of this admitted-input
route. The existing fresh-key theorem is a separate component.

When byte width is known, `recoverBytes` preserves empty input and arbitrary
leading zeros using the accepted manual fixed-width decoder. Without width
metadata, ciphertext alone does not identify leading zero bytes. The native
integer binding and its later byte-format interpretation remain explicit;
no literal AST/compiler refinement or native protocol execution is claimed.

The exact-name query checks all declarations of the three old parity modules
and the new entry. All five source/query modules are freshly checked because
the old parity modules were absent from accepted exact-source manifests.
All failures, snapshots, caps and terminal results are retained. The 2048 MiB
internal cap is preserved; the previously evidenced common import family
justifies the measured 4096 MiB OS envelope for Mathlib-dependent roots.

```
python -X utf8 outputs/research/mathematics/checkpoint_challenge_parity_entry.py verify
python -X utf8 outputs/research/mathematics/checkpoint_challenge_parity46.py verify
```

Challenge 46 is a complete mathematical subcomponent of F07. The general
padding-controller completion and full exhaustion bound for 47–48 remain
open as described in `CHALLENGE_SET6_INTERVAL_WORK.md`. F07 and the whole
project are not accepted by this subcomponent.
