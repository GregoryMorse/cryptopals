# Cryptopals challenge-text errata and clarifications

> **Live verdict (2026-12-12; checked proof cutoff 46855ca0):** 63/66 scoped Lean challenge results are accepted on stated domains and source laws; 47, 48, and 66 have no accepted full result; none is deferred. The complete 1-66 release is OPEN: 16 identified exit tests in 11 gates. F07-B/C and F21-A/B cover the three result claims; F22/F23/F27 still require substantive paper, curve/source, and host review; F24-F26/F28 freeze, audit, build, and reconcile. 56 is conditional on unproved `H_RC4`; its empirical sample does not prove the true population law. [Live status](CURRENT_STATUS.md#snapshot-what-remains) | [machine ledger](LIVE_CLOSURE_LEDGER.json).
> **This ledger:** F22: public challenge editions and the listed corrections still need a final exact-text/theorem-scope match. Earlier dated progress and queue statements below are historical evidence, not current gate dispositions.

**Live F22 status, 2026-12-11:** [Exact remaining research gate](CURRENT_STATUS.md#read-this-first-exact-remaining-work) · [machine ledger](LIVE_CLOSURE_LEDGER.json). This ledger records candidate challenge-text corrections and checked local mathematics; it is **not** final primary-edition verification. The nine substantive entries and additional prose/numbering notes still need the exact public-edition and theorem-domain matching identified in [the evidence audit](ERRATA_EVIDENCE.md). F22 remains open.

This ledger is separate from [`MD4_ERRATA.md`](MD4_ERRATA.md), which records
errors in the Wang and Naito papers.  An entry here concerns the Cryptopals
challenge text itself.  Substantive errors are separated from harmless prose
typos so a viewer can tell whether an implementation must change.

The [local evidence review](ERRATA_EVIDENCE.md#challenge-text-errata) records the checked mathematics and the remaining edition checks.

## Substantive corrections

### Challenge 17: a valid first padding guess is ambiguous

The hint says one can assume a valid tampered CBC block reveals the padding
byte. A positive first-byte query may instead expose a longer valid suffix such
as `02 02`; rarity does not provide a correctness guarantee. Flip the
penultimate byte and query again: genuine `01` remains valid, while any valid
suffix of length at least two is destroyed. The Python/C# attack requires the
confirmed unique candidate, and the Lean model proves this distinction.

Official text: <https://cryptopals.com/sets/3/challenges/17>

### Challenge 28: a secret-prefix SHA-1 MAC can be forged

The instruction to verify that one cannot produce a new MAC without the secret
key is false as a general security claim. With an observed valid
`SHA1(key || message)` tag, an attacker can extend the public chaining state,
guess the key length, and create a valid tag for
`message || glue_padding || suffix`. The very next challenge constructs this
forgery. Challenge 28's ordinary tamper check establishes only that the
**original tag** does not verify a changed message; it does not establish
unforgeability. The manual and reference checks keep this narrower claim.

Official texts: [28](https://cryptopals.com/sets/4/challenges/28) and
[29](https://cryptopals.com/sets/4/challenges/29).

### Challenge 40: reduce the CRT sum before taking its integer cube root

The final instruction says to omit the reduction. The unreduced CRT sum
in the displayed construction need not equal the ordinary integer cube.
For `m=2` and coprime moduli `5,7,11`, the ciphertext residues are `3,1,8`.
The printed unreduced sum is `2703 = 8 + 7*385`; its integer cube root
does not recover 2. Reduce modulo `385` to obtain 8 first. These tiny
moduli illustrate the CRT error, not valid RSA keys. Both implementations
and Lean check the example; see [Set 5](SET5.md).

Official text: <https://cryptopals.com/sets/5/challenges/40>

### Challenge 41: the blinding multiplier must be invertible

The instruction says to choose a random `S > 1` modulo `N` and adds “Doesn’t
matter what.” The final step multiplies by `S⁻¹ mod N`, which exists only if
`gcd(S, N) = 1`. A nonunit such as either prime factor of the RSA modulus
cannot be unblinded by that formula. The Python/C# attacks check this condition
before querying the oracle; the Lean theorem explicitly assumes it.

Official text: <https://cryptopals.com/sets/6/challenges/41>

### Challenge 45: the `g=0` acceptance has a zero-exponent exception

The text invites verification for “any other string,” and the cited Vaudenay
parameter-validation example describes `r=0` as universally accepted. With
`g=0`, the verifier computes `0^u1` where `u1 = H(message)·s⁻¹ mod q`. If
`u1=0`, the conventional modular exponentiation result is `0^0=1`, so the
verifier output is generally not `r=0`. Our concrete Lean proof accepts both
requested messages and proves the zero-exponent counterexample in the
mathematical verifier model. A strict DSA verifier rejects `r=0` before this
calculation. The `g=p+1` magic-signature result requires an invertible `z`
and a nonzero, invertible `s`; those hold for the published fixture.

Official text: <https://cryptopals.com/sets/6/challenges/45>  
Research source: [Vaudenay, §3.3](https://link.springer.com/content/pdf/10.1007/3-540-36288-6_23.pdf).
The same qualification applies to that paper's unqualified `g=0` sentence.
The counterexample is in the mathematical verifier model; no prescribed-hash
SHA-1 preimage is claimed.

### Challenge 46: an RSA modulus is not prime

The explanation says that doubling did not wrap because “the modulus is a
prime number.”  The generated RSA modulus is `n = p*q`, so it is composite.
The parity-oracle argument needs `n` to be odd, which follows because the two
RSA primes are odd.  Primality of `n` is neither true nor needed.

Official text: <https://cryptopals.com/sets/6/challenges/46>

### Challenge 59: the doubling denominator needs parentheses

The displayed formula is:

```text
m := (3*x1^2 + a) / 2*y1
```

Under ordinary left-to-right precedence this means `((3*x1^2+a)/2)*y1`.
Elliptic-curve doubling requires:

```text
m := (3*x1^2 + a) / (2*y1)
```

The Set 8 implementations use the corrected denominator and verify that every
result remains on the curve.

Official text: <https://cryptopals.com/sets/8/challenges/59.txt>

### Challenge 60: sign ambiguity is specific to one group

This corrects an earlier note in this ledger, rather than the challenge text.
Within the base subgroup of order `n`, an x-only public key identifies
`{d, n-d}`. An off-curve input belongs to the twist, whose order differs from
`n`; its x-only MAC transcript tests the scalar modulo a twist factor. Thus
`d` and `n-d` generally produce different twist transcripts. In the challenge
instance, one combined-order twist query selects exactly one member of the
base-coordinate sign pair. The solution now returns the unique scalar.

Official text: <https://cryptopals.com/sets/8/challenges/60.txt>

### Challenge 61: the exponent moduli are the orders of the local bases

Step 3 describes `ep = e' mod p` and `eq = e' mod q`, but Step 4 immediately
combines them with moduli `p-1` and `q-1`. A nonzero base modulo `p` has
an exact positive-power period equal to its multiplicative order, which
divides `p-1`. The same holds modulo `q`. When both bases generate their
full groups, the exponent classes are:

```text
ep = e' mod (p-1)
eq = e' mod (q-1)
```

For a base of smaller order, the modulus is that smaller order. For example,
`2^1` and `2^4` agree modulo 7, while 1 and 4 represent distinct classes modulo
6. Compatible local classes combine by generalized CRT, with agreement
modulo the gcd of their exact periods. A zero base gives a constant for
positive exponents and has period one on that domain.
[Exact exponent-period proof](benchmarks/fixed-width-power-periods-proofs.json)

Official text: <https://cryptopals.com/sets/8/challenges/61.txt>

## Prose and notation issues

- [Challenge 23](https://cryptopals.com/sets/3/challenges/23) rounds the
  MT19937 period to `2^19937`. The exact period is `2^19937 - 1`, as stated
  by [Matsumoto and Nishimura](https://doi.org/10.1145/272991.272995).
- [Challenge 16](https://cryptopals.com/sets/2/challenges/16) says a flipped
  ciphertext bit “completely scrambles” the plaintext block it belongs to.
  That is qualitative avalanche language, not a guarantee that every bit or
  byte changes. The following plaintext block changes by exactly the XOR
  delta applied to the preceding ciphertext block; this is the property the
  forgery and Lean proof use.
- Challenge 57, Step 1 says “Take one of the small factors `j`. Call it `r`.”
  It means a small factor **of** `j`.
- Challenge 61 spells “implementation” as “imlpementation.”
- Challenge 66 says that the coefficients are printed “in each call to `k`.”
  The surrounding algorithm and examples show that this should read “in each
  call to `add`.”

Official texts: [57](https://cryptopals.com/sets/8/challenges/57.txt),
[61](https://cryptopals.com/sets/8/challenges/61.txt), and
[66](https://cryptopals.com/sets/8/challenges/66.txt).

## Historical numbering

Challenges 65 and 66 were distributed privately after the original public Set
8.  They are now officially published as the last two entries of Set 8, so this
repository consistently names them `8.65` and `8.66`; “Set 9” survives only in
the untouched legacy archive.
