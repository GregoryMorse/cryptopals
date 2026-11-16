# Complete RSA and broadcast mathematics: challenges 39–40

This checkpoint composes the manual Euclidean inverse, modular exponentiation,
signed CRT and actual integer Newton root into complete mathematical readouts.
Native Python/C# bindings are recorded by signature and hash; no protocol is
executed and no AST/compiler refinement is claimed.

## Challenge 39

`RSAEntry.fromPrimes` constructs the private exponent from admitted distinct
primes and a public exponent coprime to `(p-1)(q-1)`. The all-residue round trip
includes messages divisible by either prime. It does not assume that the
message is a unit. Invalid arithmetic key guards are rejected explicitly;
primality itself is a certified-input admission in this deterministic route.

The signed CRT private transform agrees with the direct manual modular power.
For a positive exponent its local representative is
`1 + (d-1) % (p-1)`, in `1..p-1`. This avoids losing zero field elements when
an ordinary exponent reduction would produce zero. The separate zero-exponent
branch is exact, and the proof also covers the prime 2.

The fixed-width base-256 construction recovers every input list, including
empty input and leading zeros. The encoded integer must be below the modulus;
native byte APIs additionally admit only the recorded modulus byte width.
The stronger list theorem does not remove that native guard. The certified
prime route proves its whole key/readout/width bad event empty on this domain.
Manual Euclidean and modular-power finite-work results remain available from
the accepted imported theory.

### Fresh default keys

`RSAProbabilityEntry.wholeFailure` includes no returned key, an unsound key,
and failure of the complete computed-inverse message readout. Under the
displayed message admission this event equals the existing bounded byte
interpreter's wrong-key-or-no-key event. Thus the readout adds no uncharged
failure term.

For the default 2048-bit, exponent-3 configuration, at least `2^34` interpreter
steps and a message integer below `2^2047`, the exact bound is

```
2^-134 + 2^-222 + 2^-183 + 2^-160 < 2^-128.
```

The terms cover accepted composites/rechecks, bounded sampler failures,
exhausted prime searches and rejected-pair histories. The strong-liar quarter
count is proved in Lean. Measurable independent uniform source bytes and
`Rsa39PrimeBands.PublishedThetaBound` are **explicit premises**, not axioms.
The latter is the named prime-distribution estimate; its definition and
literature provenance remain in the accepted research scope. Neither a
deterministic fixture nor an empirical sample establishes the source law.
No physical operating-system availability guarantee, arbitrary key-size
guarantee or arbitrary-exponent generation guarantee is asserted here.

## Challenge 40

`RSAEntry.broadcast` receives the three public ciphertext integers, checks
positive nontrivial pairwise-coprime moduli, computes the **reduced** CRT
representative, takes the actual manual Newton cube root, and checks its
cube before returning. The message is not a runtime reconstruction input.

For the same message below each modulus, its cube is below the modulus
product. CRT therefore reconstructs the integer cube rather than just a
congruence. The returned root is the message, and fixed-width byte readout
preserves empty inputs and leading zeros. Inconsistent supplied byte widths
are rejected. The literal official raw-sum/root example remains covered by
`RSABroadcast.official_reduction_erratum`.

The actual Newton loop terminates in at most its initial estimate plus one
rounds. This is a finite cap, **not an optimal Newton complexity claim**.
The complete reconstruction/work bad event is empty on the displayed
coprimality, range and width domain. This route takes admitted public moduli;
it does not silently claim a bound for generating three independent keys or
for collisions between their prime factors.

## Reproducible acceptance

The source receipt distinguishes the 115 freshly checked old probability
modules from 19 already accepted sources in the registered 134-source
closure. Cached compiled artifacts alone are not accepted as source evidence.
New entry sources and both exact-name/standard-axiom queries are separately
checked. All earlier failures, source snapshots, resource measurements and
the controlled supervisor reconfiguration are retained.

```
python -X utf8 outputs/research/mathematics/checkpoint_challenge_rsa_entry.py verify
python -X utf8 outputs/research/mathematics/checkpoint_challenge_finish_f05.py verify
```

The 33–38 rows are reused unchanged when joining 33–40. This is a mathematical
component acceptance; the combined baseline and full-project goal remain
open until the later fresh publication and native release checks.
