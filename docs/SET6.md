# Set 6: implementations and proof scope

Challenges **41–48** have individual Python, C# and Lean files and the same
reviewed runners as Sets 1–5. Oracle servers own their private keys; recovery
functions receive public keys and explicitly limited query interfaces. All
examples run locally against reproducible educational fixtures.

```sh
python -m Python.Set6 6.41
python -m Python.Set6 --all
python -m Python --set 6 --all
dotnet run --project CSharp -- 6.48
dotnet run --project CSharp -- --set 6 --test
dotnet run --project CSharp -- --set 6 --json
python scripts/check_proofs.py
python scripts/check.py
```

Use `.venv/Scripts/python.exe` for direct Windows commands; the portable scripts
select it automatically. Root runners now cover **56 challenges**. Lean is pinned
to **4.35.0-rc3**, using its standard library. Video plans remain a later phase.
Random retries are bounded under the shared
[2^-128 reliability target](RELIABILITY.md). Returned attack results are
independently verified; exhausted liveness budgets raise exceptions.

| Challenge | Implementations | Checked behavior |
|---|---|---|
| [41: Unpadded RSA oracle](https://cryptopals.com/sets/6/challenges/41) | [Python](../Python/Set6/Solution6_41.py), [C#](../CSharp/Set6/Solution6_41.cs), [Lean](../lean/Solution6_41.lean) | Replay rejection, multiplicative blinding and unblinding |
| [42: RSA signature forgery](https://cryptopals.com/sets/6/challenges/42) | [Python](../Python/Set6/Solution6_42.py), [C#](../CSharp/Set6/Solution6_42.cs), [Lean model](../lean/Solution6_42.lean), [concrete Lean proof](../lean/SignatureForgeryConcrete.lean) | Manual/reference 1024-bit e=3 forgery; SHA-1/DER/block bytes tied to the concrete proof; strict and independent OpenSSL rejection |
| [43: Small DSA nonce](https://cryptopals.com/sets/6/challenges/43) | [Python](../Python/Set6/Solution6_43.py), [C#](../CSharp/Set6/Solution6_43.cs), [Lean algebra](../lean/Solution6_43.lean), [concrete Lean certificate](../lean/DSAConcrete43.lean) | Manual/reference DSA SHA-1, signing, verification and exhaustive nonce recovery; published message, k=16575, public key and private-key fingerprint formally checked |
| [44: Repeated DSA nonce](https://cryptopals.com/sets/6/challenges/44) | [Python](../Python/Set6/Solution6_44.py), [C#](../CSharp/Set6/Solution6_44.cs), [Lean algebra](../lean/Solution6_44.lean), [concrete Lean certificate](../lean/DSAConcrete44.lean) | Manual/reference all-record hash and signature checks; exact colliding-pair hashes, nonce, private key, public key and fingerprint proved |
| [45: DSA parameter tampering](https://cryptopals.com/sets/6/challenges/45) | [Python](../Python/Set6/Solution6_45.py), [C#](../CSharp/Set6/Solution6_45.cs), [Lean algebra](../lean/Solution6_45.lean), [concrete Lean certificate](../lean/DSAConcrete45.lean) | Manual/reference SHA-1 sign/verify for `g=0` and `g=p+1`; both messages and the zero-exponent qualification proved; strict validation controls |
| [46: RSA parity oracle](https://cryptopals.com/sets/6/challenges/46) | [Python](../Python/Set6/Solution6_46.py), [C#](../CSharp/Set6/Solution6_46.cs), [Lean basics](../lean/Solution6_46.lean), [all-round interval proof](../lean/RSAParityExact.lean), [two-prime RSA link](../lean/RSAParityPrime.lean) | Manual/reference oracle and published plaintext; every parity bit, exact interval recurrence, and sufficient-round uniqueness formally proved |
| [47: Simple padding oracle](https://cryptopals.com/sets/6/challenges/47) | [Python](../Python/Set6/Solution6_47.py), [C#](../CSharp/Set6/Solution6_47.cs), [Lean intervals](../lean/Solution6_47.lean), [history](../lean/PaddingOracleHistory.lean), [concrete certificate](../lean/PaddingOracleConcrete47.lean) | Manual/reference 256-bit block recovery; generic exact candidate-set narrowing and certified fixed ciphertext, block and message |
| [48: Complete padding oracle](https://cryptopals.com/sets/6/challenges/48) | [Python](../Python/Set6/Solution6_48.py), [C#](../CSharp/Set6/Solution6_48.cs), [Lean intervals](../lean/Solution6_48.lean), [concrete certificate](../lean/PaddingOracleConcrete48.lean) | Manual/reference 768-bit recovery; factor-3 blinding and a real three-interval split certified |

## RSA representation and server separation

[rsa.py](../Python/Set6/rsa.py) and [Rsa.cs](../CSharp/Set6/Rsa.cs) reuse the
Set 5 public-key and arithmetic interfaces. RSA blocks always have the modulus's
full byte width. Preserving the initial zero byte is essential for both PKCS
formats. Ciphertexts are canonical representatives in `[0,n)`.

The server uses CRT decryption:

```text
mp = c^(d mod (p−1)) mod p
mq = c^(d mod (q−1)) mod q
m  = mq + q * ((mp−mq) * invmod(q,p) mod p).
```

Native Python modular powers and .NET BigInteger.ModPow accelerate these
half-size server computations. Attack arithmetic continues to use the explicit
Set 5 modular-power, inverse and integer-root helpers. Tests compare CRT against
independent full-size modular powers and cover every residue, including
nonunits, for `n=101*107`.

[rsa-set6-fixtures.json](../data/rsa-set6-fixtures.json) records the public
OpenSSL-generated factors, commands and provenance for exact **256-, 768- and
1024-bit** moduli with `e=3`. Constructors assume prime factors supplied by the
caller; they check basic factor/exponent conditions, not primality. The large
factors are teaching fixtures rather than Lean-certified primes. Keys stay
inside the oracle object during each simulated attack; fixture factors are
intentionally public for reproducibility.

## Replay filtering and signature parsing

Challenge 41 hashes the canonical ciphertext encoding and rejects repeats.
For a nontrivial invertible multiplier s, the attacker asks about
`c'=c*s^e mod n`, then multiplies the returned plaintext by `s⁻¹ mod n`.
The code rejects nonunits and multipliers that leave c unchanged. This avoids
mistaking an ineffective multiplier, especially for c=0, for a bypass. The parallel manual route uses explicit ciphertext encoding, handwritten
SHA-256 replay fingerprints, Euclidean unit checks and modular inversion,
manual CRT private transforms, and exact-width bytes. It matches the concise
route on the 1024-bit fixture and on several small-key blinding multipliers.
[RSABlindingPrime.lean](../lean/RSABlindingPrime.lean) composes the blinding
equation with the general distinct-prime RSA decryption theorem, while the
concrete small example proves that the original and blinded SHA-256 fingerprints
differ. The [challenge 41 erratum](CRYPTOPALS_ERRATA.md) clarifies that an
arbitrary nonunit multiplier cannot be inverted.

Challenge 42 constructs `00 01 FF 00 DigestInfo(SHA1(message)) || suffix` and
rounds its integer cube root upward. The cube retains the checked prefix while
the verifier ignores the suffix. The vulnerable parser also accepts fewer than
eight FF bytes; both deviations are explicit. The strict verifier compares the
entire expected EMSA block. An honest signature verifies through OpenSSL, and
the forged signature fails there. [RFC 8017, sections 8.2 and 9.2](https://www.rfc-editor.org/info/rfc8017/)
specifies the complete signature encoding and verification rules. This example
implements the challenge's SHA-1 encoding, not a general ASN.1 parser.

## DSA equations and published transcripts

[dsa.py](../Python/Set6/dsa.py) and [Dsa.cs](../CSharp/Set6/Dsa.cs) implement:

```text
y = g^x mod p
r = (g^k mod p) mod q
s = k⁻¹ * (H(message) + x*r) mod q
w = s⁻¹ mod q
v = ((g^(H(message)*w mod q) * y^(r*w mod q)) mod p) mod q.
```

**The reduction modulo p before modulo q is essential.** The archived C#
verifier omitted it; the reviewed implementations correct that arithmetic.
The trusted published domain is loaded from
[dsa-set6-vectors.json](../data/dsa-set6-vectors.json). Strict mode checks the
generator range and order-q subgroup equation, public-key range and subgroup,
and `0<r,s<q`. It does not independently certify arbitrary negotiated p/q as
prime. An explicit vulnerable mode permits the parameter and r=0 conditions
needed by challenge 45. Ordinary signing uses OS-backed entropy; explicit
nonces are supplied only by the examples and tests.

For challenge 43, rearranging `s*k ≡ H+x*r (mod q)` gives
`x=(s*k−H)*r⁻¹ mod q`. Search covers positive nonces below 2^16. The candidate
must reproduce both r and the published public key. The recovered nonce is
**16575** and the private-key fingerprint is
`0954edd5e0afe5542a4adf012611a91912a3ec16`.

For challenge 44, subtract two signature equations with the same k and r:
`k=(H1−H2)*(s1−s2)⁻¹ mod q`. Equal s values are skipped because the denominator
has no inverse. The candidate private key must reproduce the supplied public
key. The example finds records **0 and 8**; the private-key fingerprint is
`ca8f6f7c66fa362d40760d135b763eb8527d3d52`.

The [official dataset](https://cryptopals.com/static/challenge-data/44.txt)
contains **11 messages**, each with a trailing space. Parsing removes only
line terminators. Every supplied message hash is checked, and tests independently
verify every signature through cryptography/OpenSSL. The
[integrity manifest](../data/set6-manifest.json) records a direct comparison
against the official download on 2026-10-07.

With g=0, signing produces r=0. For a nonzero reduced hash exponent, verification
collapses to v=0; ordinary signature-range validation rejects r=0. The zero
exponent exception is retained in the Lean model. With `g=p+1≡1 (mod p)`, choose
z, set `r=(y^z mod p) mod q`, and `s=r*z⁻¹ mod q`. When r and s are nonzero,
the verification exponent becomes z and the message hash disappears. Tests use
the same forged signature across distinct messages and show strict rejection.

## Exact parity recovery and the official wording correction

For `0≤m<n`, doubling either gives `2m` or `2m−n`. Since RSA n is **odd**, the
first is even and the second odd. [Challenge 46](https://cryptopals.com/sets/6/challenges/46)
calls n prime; RSA n is composite, and oddness is the relevant property.
The Lean model proves the equivalence for arbitrary odd n and includes an even-n
counterexample.

The runtime carries integer lower/upper numerators with a shared denominator,
doubled after every observation. It uses **no floating point**. After
`bit_length(n)+1` observations, public re-encryption selects the exact admissible
integer near the endpoint bounds. Tests include zero, n−1, both middle values,
nonunits and every residue of a small RSA key. The published Base64 string is
decoded in the example and recovered from the parity interface alone.

## Bleichenbacher's complete interval algorithm

The shared engines are [bleichenbacher.py](../Python/Set6/bleichenbacher.py) and
[Bleichenbacher.cs](../CSharp/Set6/Bleichenbacher.cs). They implement steps 1,
2a/2b/2c and 3 of [Bleichenbacher's 1998 paper](https://yurichev.org/Bleich1/bleichenbacher98.pdf),
including inclusive endpoint arithmetic and merging overlapping or adjacent
integer intervals. Signed floor and ceiling division are explicit in C#,
whose default integer division truncates toward zero.

For k-byte blocks, let `B=2^(8*(k−2))`. The challenge oracle checks **only**
the initial bytes `00 02`, equivalent to `2B≤m<3B`. It does not validate the
padding string or separator. Strict final unpadding separately requires at
least eight nonzero padding bytes, as specified by
[RFC 8017, section 7.2](https://www.rfc-editor.org/info/rfc8017/).

For a current interval [a,b] and accepted multiplier s, write
`2B≤m*s−r*n≤3B−1`. Enumerate:

```text
ceil((a*s−(3B−1))/n) ≤ r ≤ floor((b*s−2B)/n)
new lower = max(a, ceil((2B+r*n)/s))
new upper = min(b, floor((3B−1+r*n)/s)).
```

Keep every nonempty range. With multiple intervals, search subsequent s values
linearly. With one interval, enumerate r and search only the corresponding
bounded s range. A singleton identifies the blinded plaintext; multiplication
by the inverse of the initial blinding factor recovers the original integer.
An optional query budget defaults to two million calls; impossible zero
ciphertexts and false starting assumptions are rejected.

The 256-bit example recovers `kick it, CC` in **81,474 queries**. It also happens
to reach two intervals, and the shared complete engine handles that case.
The 768-bit example starts from a conforming block multiplied by `3⁻¹ mod n`,
ensuring a nonconforming target. It exercises initial blinding and step 2b,
reaching **three intervals** and recovering in **124,074 queries**, with initial
blinding factor **3**. The first candidate multiplier, 2, fails before 3 succeeds.
After recovery, the example reverses its initial transformation to display the
block's message. Query counts include all initial
conformity/blinding queries and agree exactly across languages. Repeated fixture
results are cached within a process; the generic attack functions remain fresh.
The final recovered representative must also re-encrypt to the input ciphertext.

For this fixed 768-bit case, Python and C# check the same recursive Lucas/Pratt
factor certificates that Lean proves, using handwritten modular exponentiation
and Euclidean gcd in their manual routes. The active P was constructed with a fully
factored predecessor; the original OpenSSL P is retained in the fixture file as
a reference. Thus the certified run has no random primality-test failure or
sampler exhaustion. Other RSA factors retain the manual and native 80-round
Miller–Rabin route. Run `python scripts/generate_padding48_pratt_data.py --check`
to verify the host certificate table matches the Lean witnesses, then
`python scripts/check_padding48_pratt_hosts.py` to check both host routes and
a deliberately altered factor.
[PARI/GP's `isprime` documentation](https://pari.math.u-bordeaux.fr/dochtml/html-stable/Arithmetic_functions.html)
describes a BPSW compositeness screen followed by an actual primality proof:
APRCL for general medium inputs and ECPP for larger ones. Its optional
Selfridge–Pocklington–Lehmer P−1 route uses predecessor factors, and
`primecert` can emit an ECPP certificate. `ispseudoprime` is the separate
probable-prime interface. The Python and C# Lucas/Pratt validators above are
our own exact, finite-certificate checkers for the active fixture; they do not
call PARI or reproduce its general APRCL/ECPP algorithms. The corresponding
Lean theorem checks the same factor tree. Consequently, the primality part of
this fixed Challenge 48 run spends **zero** of its `2^-128` total failure
allowance. AKS would add substantial proof work without improving that bound.
The 80-round Miller–Rabin route for other, uncertified factors has a distinct
`2^-160` per-odd-composite false-acceptance bound under independent uniform
witnesses; every challenge using it must also count all candidate tests and
all other failure events in its *whole-challenge* budget. The exact Lucas
checker is now reusable in Python and C# for any supplied complete P-1 factor
tree; the Challenge 48 fixture uses that shared checker. The round-budget
helper computes the minimum Miller-Rabin rounds for an explicitly allocated
false-prime allowance across a bounded number of tests. For example, at most
`2^27` tests and an allocated `2^-133` error require 80 rounds. This does not
allocate the sampler, search or other challenge failure events.

## Lean guarantees and limits

| Model | Proven result |
|---|---|
| 6.41 | RSA multiplication under explicit round-trip hypotheses; inverse-backed unblinding; replay-filter behavior and a small certified bypass |
| 6.42 | Ignored suffix acceptance versus exact-block rejection; ceiling cube bounds and sufficient prefix-window/no-wrap conditions |
| 6.43 | Private recovery from the modular signing equation and an inverse certificate; canonical exactness; published 160-bit r-inverse and recovery computation |
| 6.44 | Subtracting repeated-nonce equations; modular nonce recovery and exactness; equal-signature denominator rejection |
| 6.45 | Degenerate generator powers, hash independence, magic-signature inverse relations and generator-range rejection |
| 6.46 | Odd-modulus parity equivalence; both rational-half update invariants; preserved numerator width and uniqueness once the interval is narrow enough |
| 6.47 | Prefix quotient/interval equivalence, exact floor/ceiling refinement and bounded search; arbitrary-round candidate-set invariant and singleton recovery; concrete 256-bit encryption, decryption, padding and message certificate |
| 6.48 | Union refinement retains every admissible candidate; safe adjacency/overlap merging; empty-range rejection, singleton recovery and undoing blinding; concrete 768-bit blinding and real three-interval split. Both RSA factors have checked recursive Lucas certificates. |

[DSAAlgebra.lean](../lean/DSAAlgebra.lean) works with integer residue congruence
and supplied inverse certificates; it does not postulate a cryptographic field.
[PaddingIntervals.lean](../lean/PaddingIntervals.lean) proves the interval
formulas generically for signed integers and positive divisors. The RSA
homomorphism proofs reuse the Set 5 modular-power identities and explicitly
state required round trips.

These are mathematical attack models, not compiler-level refinement proofs of
Python/C#. The models do not prove universal termination or query complexity of
the adaptive padding search, arbitrary RSA/DSA primality, SHA-1 or ASN.1 serialization. The
signature-forgery theorem supplies sufficient prefix geometry; the full 1024-bit forgery for “hi mom” is now proved with concrete
SHA-1 and DER byte encoding, cube geometry, prefix acceptance and strict
mismatch. Runtime tests additionally compare the manual and reference routes. DSA verification's complete group theorem
and the full 44.txt transcript and the 223-round padding-oracle search/merge trace are checked independently at runtime, rather
than formalized end to end.

[AuditSet6.lean](../lean/AuditSet6.lean) and [AuditSet6Concrete48.lean](../lean/AuditSet6Concrete48.lean) cover **166 public theorems**.
Across Sets 1–6, every public theorem is audited. Only Lean's standard
foundational axioms are permitted; missing/duplicate entries and additional
axioms fail the checker. No `sorry`, `native_decide` or custom cryptographic
axioms are used.

```sh
cd lean
lake build
lake env lean --run Runner.lean --set 6 --all
lake env lean -M 2048 AuditSet6.lean
lake env lean -M 2048 AuditSet6Concrete48.lean
```

## Validation

[Python tests](../tests/test_set6.py) cover all published examples, full small-key
CRT/parity residue spaces, native modular-power comparison, independent
OpenSSL RSA and DSA signature verification, all dataset hashes/signatures,
strict-validation controls, exact interval unions versus exhaustive candidate
enumeration, padding boundaries, and bounded rejection for a false oracle.
[C# checks](../CSharp/Set6/Checks.cs) cover the same attacks and key controls.
Cross-language tests compare every CLI result and all recovered integers,
messages, signatures, query counts, interval counts and blinding factors.
The root check command also runs the earlier sets and existing studio checks.
