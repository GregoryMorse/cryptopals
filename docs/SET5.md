# Set 5: implementations and proof scope

Challenges 33–40 have individual Python, C# and Lean files, the same reviewed
runners as Sets 1–4, and separate participants, relays, registrations and login
sessions. These are the public Cryptopals exercises, executed entirely with local
fixtures and in-process message exchanges. The original solutions remain in Legacy.

```sh
python -m Python.Set5 5.33
python -m Python.Set5 --all
python -m Python --set 5 --all
dotnet run --project CSharp -- 5.40
dotnet run --project CSharp -- --set 5 --test
dotnet run --project CSharp -- --set 5 --json
python scripts/check_proofs.py
python scripts/check.py
```

Use the repository environment for direct commands
(`.venv/Scripts/python.exe` on Windows). Scripts select it automatically.
Root runners now cover **40** challenges. Set 5 defaults to 5.33.
Lean remains pinned to **4.35.0-rc3**, with its standard library.

| Challenge | Implementations | Checked behavior |
|---|---|---|
| [33: Diffie–Hellman](https://cryptopals.com/sets/5/challenges/33) | [Python](../Python/Set5/Solution5_33.py), [C#](../CSharp/Set5/Solution5_33.cs), [Lean](../lean/Solution5_33.lean) | Small and published 1536-bit groups, manual modular exponentiation, agreement |
| [34: Key fixing](https://cryptopals.com/sets/5/challenges/34) | [Python](../Python/Set5/Solution5_34.py), [C#](../CSharp/Set5/Solution5_34.cs), [Lean](../lean/Solution5_34.lean) | Replace both public values by p and read both echo directions |
| [35: Negotiated generators](https://cryptopals.com/sets/5/challenges/35) | [Python](../Python/Set5/Solution5_35.py), [C#](../CSharp/Set5/Solution5_35.cs), [Lean](../lean/Solution5_35.lean) | All three generators and four exponent-parity combinations, independent endpoint keys |
| [36: SRP](https://cryptopals.com/sets/5/challenges/36) | [Python](../Python/Set5/Solution5_36.py), [C#](../CSharp/Set5/Solution5_36.cs), [Lean](../lean/Solution5_36.lean) | Verifier registration, valid/wrong passwords, separate one-use sessions |
| [37: Zero-key SRP](https://cryptopals.com/sets/5/challenges/37) | [Python](../Python/Set5/Solution5_37.py), [C#](../CSharp/Set5/Solution5_37.cs), [Lean](../lean/Solution5_37.lean) | Password-free proofs for true multiples of N, validation negative controls |
| [38: Dictionary SRP](https://cryptopals.com/sets/5/challenges/38) | [Python](../Python/Set5/Solution5_38.py), [C#](../CSharp/Set5/Solution5_38.cs), [Lean](../lean/Solution5_38.lean) | Honest simplified login and offline reconstruction using public captures |
| [39: RSA](https://cryptopals.com/sets/5/challenges/39) | [Python](../Python/Set5/Solution5_39.py), [C#](../CSharp/Set5/Solution5_39.cs), [Lean](../lean/Solution5_39.lean) | Signed EGCD, inverses, prime generation, integer/byte round trips |
| [40: Broadcast RSA](https://cryptopals.com/sets/5/challenges/40) | [Python](../Python/Set5/Solution5_40.py), [C#](../CSharp/Set5/Solution5_40.cs), [Lean](../lean/Solution5_40.lean) | Three independent public ciphertexts, reduced CRT and exact integer cube root |

## Arithmetic and reproducibility

[arithmetic.py](../Python/Set5/arithmetic.py) and
[Arithmetic.cs](../CSharp/Set5/Arithmetic.cs) implement square-and-multiply,
extended Euclid, modular inversion, rejection sampling, integer Newton roots
and Miller–Rabin. No floating-point roots or built-in modular exponentiation
are used in the solutions; built-in powers serve as independent test references.

Integer encodings are unsigned, minimal, big endian; zero is the single byte
`00`. The concise routes use native integer/`BigInteger` byte conversion;
parallel explicit-shift encoders and decoders agree on small and 1536-bit values.
The manual rejection sampler reads the same entropy bytes with explicit shifts.
Arbitrary-precision integer arithmetic remains the runtime representation of
the mathematical integers modeled in Lean.
Hash inputs never depend on signed little-endian defaults. Multi-integer hash
fields use four-byte big-endian byte lengths followed by each integer's encoding.
For example, `(1, 512)` and `(258, 0)` cannot collide through ambiguous concatenation.

Participants use OS-backed entropy by default. Named `FixtureEntropy` seeds and
explicit exponents make examples reproducible in both languages. Private exponents
and keys stay inside each participant; attackers receive public messages and the
explicit protocol interface. Tests exercise binary payloads and UTF-8 passwords.

## Diffie–Hellman and relays

The core identity is

```text
A = g^a mod p
B = g^b mod p
B^a mod p = A^b mod p = g^(ab) mod p.
```

The small example uses `p=37, g=5, a=17, b=29` and obtains `s=19`.
The second uses the exact prime from challenge 33 and nontrivial deterministic
exponents. The echo key is `SHA1(encode_integer(s))[:16]`. Each direction uses a
fresh 16-byte IV and PKCS#7 padding. The reference packets use maintained
AES; the manual participant derives its key with explicit integer encoding and
manual SHA-1, then uses explicit padding and standalone AES-CBC for packets.
Seeded participant pairs produce identical packets and recover binary payloads.
A public `Cryptopals echo\0` frame precedes arbitrary message bytes.

In challenge 34, the relay replaces both public values by `p`. Protocol exponents
are positive, so each endpoint computes `s=0`. The relay derives the same key from
the known integer zero and reads both packets without replacing their ciphertext.
The relay and both participants also have a manual mode using explicit key
serialization, manual SHA-1 and standalone AES-CBC. Seeded exchanges give the
same request, reply and intercepted binary plaintexts as the reference route.
The pure arithmetic helper permits exponent zero, where `p^0 mod p=1`; the protocol
participant rejects it. The Lean proofs retain this distinction.

In challenge 35, Alice retains her original `g=2`. Bob sees the injected generator,
and the relay forwards a chosen Alice public value to Bob:

| Bob's generator | Value forwarded to Bob | Bob's secret | Alice's possible secret |
|---|---|---|---|
| 1 | 1 | 1 | 1 |
| p | 0 | 0 | 0 |
| p−1 | 1 | 1 | 1, or p−1 when both exponents are odd |

Simply changing the generator does not generally give both endpoints the same
key. The relay therefore decrypts Alice's request with the small public set of
possible keys and re-encrypts it for Bob, then performs the reverse translation.
Strict padding **and the public frame** select a unique candidate; the attacker
does not compare against the demonstration's known message. All twelve cases are
tested, including the odd/odd case where Alice and Bob derive different keys.

The relay also has a manual mode: it derives each candidate key with explicit
integer encoding and manual SHA-1, decrypts and re-encrypts with standalone
AES-CBC, and retains separate keys for Alice and Bob. All twelve generator and
exponent-parity fixtures yield identical packets and interceptions across routes.

The optional hardened mode rejects the three degenerate generators and public
values outside `1 < public < p−1`. This demonstrates the specific validation
failure; it does not certify arbitrary negotiated primes, subgroup membership,
authenticated negotiation or a production DH protocol.

## SRP registration, proof and capture

The server holds only identity, salt and verifier `v=g^x mod N`. The client holds
its password and private exponent. Each login creates a separate server session;
its first proof attempt consumes it, including a failed attempt. Client responses
are also one-use. Default server exponents are freshly sampled per login.

This is the **Cryptopals variant** with `g=2, k=3` and SHA-256:

```text
x = SHA256(salt || UTF8(password)) interpreted as an unsigned integer
A = g^a mod N
B = (3*v + g^b) mod N
u = SHA256(length_prefixed(A, B)) interpreted as an unsigned integer
S_client = (B - 3*g^x)^(a + u*x) mod N
S_server = (A*v^u)^b mod N
K = SHA256(encode_integer(S))
proof = HMAC-SHA256(key=K, message=salt).
```

The manual route implements UTF-8, unsigned integer and length-prefixed field
encoding, all 64 [FIPS 180-4 SHA-256](https://nvlpubs.nist.gov/nistpubs/fips/nist.fips.180-4.pdf)
rounds, and [RFC 2104 HMAC](https://www.rfc-editor.org/info/rfc2104/)
without invoking cryptographic libraries. The concise route still uses platform
SHA-256/HMAC as an independent reference. Both routes agree on published
SHA-256 and [RFC 4231](https://www.rfc-editor.org/info/rfc4231/) HMAC vectors,
padding and key-normalization boundaries, Unicode passwords, session transcripts,
wrong passwords and replay rejection. Lean models the concrete SHA-256/HMAC
byte route, checks both published vectors, proves integer byte round-trip for
all natural numbers, and instantiates SRP agreement with the actual serialized
hash inputs and HMAC proof. The Lean password input is already a byte list;
UTF-8 conversion is checked against the platform encoders in Python and C#.
Cryptographic collision and password-guessing resistance are outside the
algebraic agreement theorem; no unconditional 2^-128 security claim is made.

Subtraction is normalized modulo N in both implementations. Inputs include
nonempty identities, 16-byte salts, positive ephemeral exponents, nonzero u and
valid server public values. The server checks identity before creating a session.
[SRP in RFC 5054](https://www.rfc-editor.org/info/rfc5054/) provides the official
protocol context and public-value checks; its SRP-6a hashing, padded encodings,
multiplier derivation and TLS framing differ. These examples do not implement its
wire format, TCP/TLS transport or mutual server-authentication proof.

The challenge 37 server deliberately accepts noncanonical A. If `A=t*N` and
`b>0`, then `(A*v^u)^b mod N=0` for any verifier. The attacker uses only the
server's public challenge and a proof derived from zero. Examples use `0, N, 2N,
5N`; tests also use the actual integer `N^2`. Computing `ModPow(N, 2, N)` would
produce zero rather than test a distinct noncanonical public value. Both the concise and manual SHA-256/HMAC attacker and server routes accept the
same five multiples, including `N²`, and reject the `N+1` negative control.
Lean instantiates the zero-secret result with the concrete manual proof function.
The hardened server requires `0<A<N` and rejects all these cases.

Simplified SRP uses `B=g^b mod N` and a fresh nonzero 128-bit u. An impersonated
server can choose b, salt and u, capture A and the client's proof, then test words
offline using `S_guess=(A*(g^x_guess)^u)^b mod N`. The implementation accepts
nontrivial chosen parameters as well as `b=u=1`. It deduplicates words while
preserving order and returns **all** matches. A missing password gives no result;
hash/transcript collisions do not justify assuming uniqueness. The parallel manual
route carries explicit UTF-8, SHA-256/HMAC, bounded sampling, byte comparison
and duplicate checking through the honest and impersonated sessions. Both routes
produce identical public captures and candidate lists for chosen nontrivial
(b,u) pairs, including Unicode and empty passwords. Lean proves the concrete
manual proof of the true password appears whenever it is in the finite dictionary
and every returned candidate matches the captured transcript.

## Textbook RSA and independent fixtures

The RSA manual route uses explicit hex and big-endian integer conversions,
length-preserving byte records, the handwritten extended Euclidean algorithm,
Miller–Rabin with manual entropy sampling, and square-and-multiply. The concise
route retains native conversion and gcd helpers. The two routes match on the
fixed 512-bit fixtures and seeded generated primes. Lean proves the general
round trip for any two distinct true primes and any message below their product,
including messages sharing a factor with the modulus. It derives the exponent
relation from the computed Euclidean inverse and proves the fixed-width byte
envelope preserves value and leading zeros. The 101×107 teaching key is a
concrete theorem covering all 10,807 residues; larger fixture primes are
runtime checked, without separate Lean primality certificates. Miller–Rabin
false-prime risk has a finite union bound in [RELIABILITY.md](RELIABILITY.md);
the Challenge 39 source-shaped prime and pair search, including exhaustion,
has a conditional whole-run bound in [RELIABILITY.md](RELIABILITY.md). Its
assumptions are IID uniform OS bytes and the named published prime-population
estimate; the six historical 512-bit fixture factors do not have separate
Lean primality certificates.


RSA uses distinct probable primes, `n=p*q`, `phi=(p−1)*(q−1)`, `e=3` and
`d=invmod(e, phi)`. Invalid exponents, composite/equal factors and noninvertible
e are rejected. Integer messages and ciphertexts must lie in `[0,n)`.
Byte ciphertext records include the original byte length, preserving leading
zero bytes and the empty message. This metadata supplies byte formatting; the
integer broadcast attack recovers no unknown original length by itself.

`RsaPrivateKey.generate` / `Generate` defaults to a 2048-bit modulus and OS entropy.
The bounded examples load three independent public **512-bit teaching fixtures**
from [rsa-set5-fixtures.json](../data/rsa-set5-fixtures.json). Six distinct 256-bit
primes were generated and checked independently with OpenSSL; version and commands
are recorded in the file. The prime factors are intentionally public fixtures.
The tests also validate these private keys independently through cryptography/OpenSSL.

Miller–Rabin uses the seven
[recorded deterministic bases for integers below 2^64](https://miller-rabin.appspot.com/).
Larger integers use 80 independently sampled witnesses by default. For a fixed odd
composite, independent uniformly chosen witnesses give the usual at-most
`4^(-80) = 2^-160` false-positive bound per candidate. Prime search examines at
most `2^17` candidates per prime search. Across all 256 possible key-pair
attempts and final checks, fewer than `2^27` witness batches give a
`2^-133` union bound. Lean checks the exact finite-outcome inequality; see
[the reliability contract](RELIABILITY.md). The source-shaped fresh-prime
exhaustion and accepted-pair obligations are discharged under the hypotheses
stated in [the reliability contract](RELIABILITY.md).
Probable-prime testing is not a Lean primality certificate. Generation requires
exact modulus bit length and `gcd(e,phi)=1`.

For supplied RSA factors, both hosts also expose an **optional exact PARI/GP
reference route**: Python's `RsaPrivateKey.from_primes(...,
prove_with_pari_gp=True, gp_executable="gp")` and C#'s
`RsaPrivateKey.FromPrimes(..., proveWithPariGp: true, gpExecutable: "gp")`.
The adapters in [Python](../Python/Set5/pari_gp.py) and
[C#](../CSharp/Set5/PariGpPrimality.cs) invoke `gp -q -f` with
`isprime(n,0)`, parse only an exact `0` or `1`, and raise on an unavailable
executable, timeout or malformed result. They do not use `ispseudoprime`.
PARI's [current `isprime` documentation](https://pari.math.u-bordeaux.fr/dochtml/html-stable/Arithmetic_functions.html)
describes a Baillie–PSW compositeness screen followed by a suitable rigorous
P−1, APR-CL or ECPP proof. The default standalone challenge route remains
the handwritten 80-witness Miller–Rabin implementation, whose full-run
probability accounting is described above. The fixed Challenge 48 route uses
its in-repository exact recursive Lucas certificates. GP is an optional
library reference, not a hidden premise of either Lean result.

These are textbook RSA primitives: randomized padding such as
[RSAES-OAEP in RFC 8017](https://www.rfc-editor.org/info/rfc8017/) is absent
because repeated unpadded plaintext is the condition challenge 40 explores.

## Broadcast recovery and the official erratum

For three pairwise coprime moduli and the same integer plaintext `m<n_i`,

```text
N = n0*n1*n2
M_i = N/n_i
cube = SUM(c_i * M_i * invmod(M_i, n_i)) mod N.
```

CRT gives the unique representative in `[0,N)`. Since `m^3<N`, that
representative is the ordinary integer cube `m^3`. The final step takes its integer
cube root and requires an **exact** cube, then checks that the root is admissible
under each public key. Inputs with wrong counts, exponents, shared factors,
noncanonical residues or a non-cube reconstruction are rejected.

The [official challenge 40](https://cryptopals.com/sets/5/challenges/40) ends with
an instruction to omit the final reduction. **That instruction is incorrect for
the unreduced sum in its own formula.** For a compact counterexample, take
`m=2` and pairwise coprime moduli `5,7,11`. Their ciphertext residues are `3,1,8`:

```text
raw sum = 3*77*3 + 1*55*6 + 8*35*6 = 2703 = 8 + 7*385
floor cube root of raw sum = 13
raw sum mod 385 = 8
cube root of 8 = 2.
```

These tiny moduli illustrate the CRT formula, rather than serve as valid RSA
key fixtures. Both runtime tests and a kernel-checked Lean theorem certify the
counterexample. The main example uses three independent RSA keys and a message
whose cube exceeds every individual modulus, requiring genuine CRT reconstruction.

## Lean scope

[ModularArithmetic.lean](../lean/ModularArithmetic.lean) proves a terminating
recursive square-and-multiply model equals ordinary exponentiation modulo n,
then proves reduction, exponent addition, product powers and nested powers.
Runtime implementations use iterative square-and-multiply. These mathematical
models and runtime tests do not constitute compiler-level refinement proofs.

| Model | Proven result and explicit limits |
|---|---|
| 5.33 | DH agreement for arbitrary natural modulus, generator and nonnegative exponents; range and small vector |
| 5.34 | Positive exponents applied to injected p give zero; any deterministic key derivation agrees; range validation rejects p |
| 5.35 | General `(p−1)^2 mod p=1` for p>1; even/odd closed forms, known generator secrets and all parity cases |
| 5.36 | Modular subtraction removes the verifier term; client/server secrets agree for any positive modulus; any deterministic proof function agrees; session replay is rejected |
| 5.37 | Every A=tN forces zero for positive b, independently of password verifier; canonical validation rejects every multiple |
| 5.38 | Correct guesses reconstruct the captured secret for arbitrary chosen b/u; dictionary search is sound/complete and retains collisions |
| 5.39 | Recursive EGCD returns the gcd and signed Bézout identity; inverses are canonical and correct; RSA round-trip theorem uses an explicit power-period certificate |
| 5.40 | Inverse-backed CRT has all three residues, boundedness and uniqueness; admissible messages satisfy the cube bound and exact recovery; official reduction erratum |

The RSA theorem's period certificate asserts `m^(period+1) mod n=m` for every
`m<n`, including nonunits. It is **proved by kernel computation** for
`p=5,q=11,n=55,period=40,e=3,d=27`, covering every residue. The generic theorem
then proves round trips whenever a supplied certificate and inverse-exponent
relation hold. A general Fermat/Euler theorem deriving that certificate from
arbitrary prime factors is not included, and the large fixture factors have no
Lean primality certificates.

[IntegerRoots.lean](../lean/IntegerRoots.lean) implements terminating binary search
and proves both floor-root bounds and exact recovery of any natural cube. Runtime
roots use integer Newton; tests check large exact and adjacent powers. The Lean
CRT formula specializes to three moduli, whereas the runtime CRT helper supports
any nonempty list of pairwise coprime moduli.

Hash/HMAC operations in SRP proofs are arbitrary deterministic functions: equality
of inputs proves agreement without assuming collision resistance. Set 5 does not
formally verify SHA-256/HMAC, runtime serialization, entropy distributions, network
transport, CBC framing or constant-time machine behavior. DH/SRP group-parameter
security is outside these arithmetic theorems.

[AuditSet5.lean](../lean/AuditSet5.lean) covers its public theorems.
Across Sets 1–5, the checker
rejects missing/duplicate audit entries and dependencies beyond Lean's standard
foundational axioms. No `sorry`, `native_decide` or custom cryptographic axioms are used.

```sh
cd lean
lake build
lake env lean --run Runner.lean --set 5 --all
lake env lean AuditSet5.lean
```

## Validation

[Python checks](../tests/test_set5.py) and [C# checks](../CSharp/Set5/Checks.cs)
cover modular powers against independent built-ins, signed Bézout coefficients,
inverse rejection, roots at large exact/adjacent powers, strong pseudoprimes,
independent OpenSSL fixtures, all twelve generator cases, binary echo messages,
UTF-8 passwords, session isolation/replay, dictionary captures and malformed inputs.
RSA is also tested for **all 10,807 residues** of `p=101,q=107,e=3`.

Cross-language tests compare each episode's CLI output and complete deterministic
public transcripts: DH packet IVs/ciphertexts, SRP salt/verifier/public values/proof,
dictionary capture, seeded RSA generation, ciphertexts and broadcast recovery.
The root check script also runs all 40 reviewed examples, every set's C# checks,
all Lean audits/models and the existing studio/video checks.

The challenge 40 manual route uses explicit integer serialization, Euclidean coprimality checks, modular inverses, reduced CRT and an exact integer cube root. It matches the concise route on all public records and rejects malformed residues, exponents and non-cubes. Lean proves the CRT and exact-cube result and the official omitted-reduction erratum.
