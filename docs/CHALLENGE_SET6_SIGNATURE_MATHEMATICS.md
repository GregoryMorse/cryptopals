# Complete arithmetic and selection mathematics: challenges 41–45

The mathematical clients receive public inputs and observations. They do not
receive the secret message, correct nonce, recovered key or a successful root
as runtime inputs. This acceptance is domain-qualified mathematics. Native
bindings are checked by signature/hash; no native protocol is executed or
claimed compiler-verified.

## 41: full observation and byte readout

The private RSA exponent is computed by manual Euclid from distinct admitted
prime factors. The original and multiplier round trips follow for all residues,
including nonunits. The optional observation is unblinded with the computed
inverse and restored to the recorded byte width, retaining empty/leading-zero
encoding behavior. A rejected observation is propagated as `none`.

The complete public-input route chooses the multiplier **2 internally**;
the caller supplies no successful multiplier. Odd prime factors make 2 a unit.
Doubling changes every nonzero canonical message, so the corresponding
ciphertext differs. A zero message is a genuine fixed-point exception.

The native hashed replay-cache interpretation additionally requires that the
two actual SHA-256 fingerprints differ. This explicit pair-separation premise
is not inferred merely from unequal ciphertexts, from an ideal hash population,
or from a generic collision-resistance slogan. No injection of all RSA
ciphertexts into 256-bit digests is claimed. The whole fixed-route wrong-or-none
event is empty **on this displayed observation domain**. This does not claim
an unconditional bound for arbitrary replay histories, collisions or a native
random-multiplier retry policy. Those are separate release/model boundaries.

## 42: constructed root, general rounding room and width

The constructor computes the actual manual Newton ceiling of `header*scale`,
checks range and both prefix-window endpoints, then returns the root or `none`.
Its general theorem derives sufficient room from

```
header*scale <= bound^3,     3*bound^2 < scale,
(header+1)*scale <= modulus.
```

The root itself is never supplied as a successful witness. A base-256 decoding
proof shows every 39-byte header `[0,1] ++ tail`, with a 37-byte tail, is below
`2^297`. For `scale=2^712`, every modulus at least `2^1023` has the required
room. Thus the theorem covers arbitrary digest tails of the stated shape;
the separate accepted SHA-1/DigestInfo/“hi mom” certificates remain intact.

Every returned root is in range and its cube modulo the modulus lies in the
accepted window. Any strict block outside that window is rejected. The
existing actual Newton finite-work theorem is reused, without claiming an
optimal iteration rate or arbitrary ASN.1-parser behavior.

## 43: complete bounded positive-nonce search

The client enumerates `0..limit`, rejects zero, constructs each private
candidate with the manual inverse of `r`, and checks the public observations.
The theorem gives exact candidate membership, retains compatible ties and
includes the actual nonce/key under the signing equation and nonce admission.
There are at most `limit+1` constructed candidates; no random exhaustion is
hidden in this finite search.

The first returned key is correct under the generator's **exact order** and
canonical private-key range. The uniqueness property is derived from that
order through the modular-power/ZMod bridge; it is not an assumed successful
search result. Certified/admitted DSA parameters and the true nonce being in
the supplied finite interval remain visible domain conditions. No general
arbitrary-nonce recovery guarantee or unproved fingerprint collision law is
asserted. Published digest, public-key and fingerprint certificates are reused.

## 44: every record pair and signed difference

The pair constructor enumerates each pair of record positions in order. Lean
proves membership for every `i<j` and exactly `n(n-1)/2` pairs. The client
computes the signed modular inverse of the signature difference, then the
nonce and private candidate, checking the public observations. It never
receives the colliding pair as a runtime selection hint.

Completeness follows from any in-range repeated-nonce pair in the input,
the two signing equations and the required unit conditions. Equal signatures
and noninvertible differences are rejected explicitly. The first returned key
is correct under the same exact-order/canonical-range admission as 43.
Wrong or absent readout and the full finite pair/candidate bounds are part of
the whole bad event. Previously unreceipted literal record/hash certificates
are freshly source-checked rather than treated as cached proof evidence.

## 45: both parameter cases

The magic construction computes `r = y^z mod p mod q`, then `s` and its
verification exponent using manual inverses. Its guard checks parameter
ranges and both unit conditions. Every returned pair verifies for **every**
hash under the displayed `p+1` generator model. No correct inverse or
verification exponent is supplied by the caller.

For the zero generator, Lean proves the exact equivalence between acceptance
and a positive first verification exponent when `p,q>1`; the zero exponent
is not silently treated as zero. Strict signature validation rejects `r=0`,
and the accepted legacy generator guards reject both degenerate generators.
The whole construction wrong-or-none event is empty on its explicitly
checked arithmetic domain, not for arbitrary choices of `z` or invalid inputs.

## Evidence

The source/name receipt audits the four new entry modules and all relevant
legacy declarations, including the three old sources missing from the accepted
manifest. Every development failure, exact source snapshot, terminal result and
measured memory cap is retained. The previous 1–40 rows remain unchanged.

```
python -X utf8 outputs/research/mathematics/checkpoint_challenge_signature_entry.py verify
python -X utf8 outputs/research/mathematics/checkpoint_challenge_finish_f06.py verify
```

This component does not publish a fresh combined theorem count or close the
whole 1–66 project. The next ordered round is F07, challenges 46–48.
