# Challenge 61: ordered mathematical work

The user explicitly deferred challenge 60 on 2026-11-17. Its eight additional
passing source checks are retained in
`outputs/research/mathematics/twist-client60-wip.json`; no challenge-60 final
name/axiom audit or acceptance receipt was produced. The active round is F16,
challenge 61. Challenges 47, 48 and 60 remain unaccepted deferrals.

This work inspects mathematical sources only. Existing P32 verification
identities, exact-order certificates, RSA prime/local-log certificates and
all-residue private-key proofs remain reusable. A checked successful literal
is not a general parameter-search completion theorem.

## Execution order

1. **Generator-selection geometry.** `KeySelectionGeometry61.lean` has a
   zero-diagnostic source check for the scalar-action injection, unique
   zero-denominator exclusion, generator injection, fractional public-point
   injection, verification identity and nonidentity result. It also proves
   the zero-message-coefficient degeneracy and the effect of negating the
   verification point. This is source evidence; final endpoint/axiom and
   challenge acceptance remain pending.
2. **Deterministic finite choice.** Prove that four distinct nonzero choices
   suffice when the message coefficient is nonzero. At most one denominator,
   one unchanged generator and one unchanged public point are excluded. Join
   this count to the actual four-entry first-match program over the prime
   scalar field; do not provide a successful choice as an input.
3. **Zero coefficient and full ECDSA entry.** Retaining the original
   verification point forces the old public point when its message
   coefficient is zero. Use the negated verification point, whose x-coordinate
   is unchanged, and discharge the odd-prime/nonidentity conditions. Compose
   manual inverse/scalar arithmetic, exact order and actual acceptance checks.
   Bound all rejected candidates and the complete wrong-or-absent event.
4. **RSA entry and selection domain.** Compose manual local logarithms,
   complete factorizations, generalized CRT, exponent invertibility, primality
   admission and the all-residue private roundtrip. Audit the claimed generated
   parameter domain separately from the literal certified primes. Record any
   unavoidable selection hypothesis or impossibility rather than treating
   one successful certificate as a general search guarantee.
5. **F16 audit.** Query the exact final signatures and allowed axiom closures;
   accept both variants only with their displayed domains, finite work and
   complete failure allocations. Keep the published combined baseline and
   native execution/release gates separate.

Steps 1 and 2 now have zero-diagnostic source checks in
`KeySelectionGeometry61.lean` and `KeySelectionChoice61.lean`. Step 2 includes
the actual four-entry first-match selector's completion theorem; the generic
field model still needs its manual modular-arithmetic refinement in step 3.
Neither source check accepts the full ECDSA or RSA variant.

The prime-order field condition is `q > 4`. Step 3 has a separate obligation
for the zero message coefficient. Its behavior is algebraic and applies
regardless of the parameter sampling law.

## RSA arithmetic criterion

For distinct primes `p` and `q` and positive exponents `e` and `d`, the
roundtrip of manual modular exponentiation fixes every residue below `p*q`
exactly when `e*d ≡ 1 mod lcm(p−1, q−1)`. The converse reduces to the two
prime fields and checks every unit through its canonical representative.
Sufficiency handles zero separately in each field and therefore covers
zero divisors of the product. The general power-map theorem accounts
for exponent zero as well. When the factors coincide, the residue `p` is
a counterexample to every power exponent greater than one modulo `p²`.

The common period also gives an exact existence criterion. A public
exponent coprime to that period has one private exponent in the least-residue
range that works for every residue. A public exponent that fails this
coprimality test has no such private exponent.

The arithmetic theorem is independent of parameter discovery and signature
inputs. Challenge 61's generated-parameter completion and failure bound
remain open.

The statements and proofs are in `lean/TwoPrimePowerRoundtrip.lean`.
The seven endpoint names, the Lean version and the measured memory are recorded
in [the arithmetic receipt](benchmarks/key-selection61-rsa-roundtrip.json).
