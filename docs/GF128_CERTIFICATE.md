# The GCM reduction polynomial: computational certificate

The Python and C# GCM code represents a field element as 128 polynomial
coefficients. Bit `i` is the coefficient of `X^i`; multiplication reduces by

```text
P(X) = X^128 + X^7 + X^2 + X + 1.
```

For a degree-128 polynomial over `F₂`, Rabin's irreducibility criterion has
only one distinct prime divisor of the degree to check, namely 2. It requires
`X^(2^128) ≡ X (mod P)` and `gcd(P, X^(2^64) - X) = 1`.

The exact certificate values are:

| Polynomial | Coefficient bits in hexadecimal |
|---|---|
| `R = X^(2^64) mod P` | `61651fea6b5832b944e598a795a299f6` |
| `U` | `9e4af928ddbc838a41a8cafd2c95b018` |
| `V` | `34f319a5fb685836214ec51f73e3547b` |

The second 64 squarings of `R` return `X`. Moreover, the following exact
identity holds in `F₂[X]`, with addition and subtraction both represented by
coefficientwise XOR:

```text
U · (R + X) + V · P = 1.
```

[`GF128Bit.lean`](../lean/GF128Bit.lean) kernel-checks the two Frobenius
segments and the 256-bit carry-less multiplication identity.
[`GF128Polynomial.lean`](../lean/GF128Polynomial.lean) proves that the
bounded, non-overflowing carry-less loop denotes multiplication in Mathlib's
`F₂[X]`, proves that the executable 128-bit `timesX` step denotes
multiplication by `X` modulo `P`, and inductively proves that the complete
128-step multiplier denotes polynomial multiplication modulo `P`. The same
file lifts the checked 64- and 128-step Frobenius vectors to polynomial
congruences, proves that `P` is monic of degree 128 and divides
`X^(2^128) - X`, then proves the exact Bézout identity and
`IsCoprime (R + X) P`. Python and C# check the Frobenius values and
`U · (R + X) ≡ 1 (mod P)` using their production field multipliers.

[`GF128Rabin.lean`](../lean/GF128Rabin.lean) proves the degree-128 instance
of Rabin's criterion from these certificates and concludes that `P` is
irreducible. Its quotient is a field with exactly `2^128` elements; Lean also
proves a bijection from all 128-bit words to that field that preserves XOR and
the executable 128-step multiplier. Thus the bit-vector multiplier itself is
associative and commutative, and every nonzero word has a multiplicative
inverse. The executable repeated-squaring loop denotes exponentiation by
`2^steps`; in particular, its 127-squaring result squares back to its input
for every 128-bit word, and squaring is injective. This proves the unique
square-root operation used by the repeated-nonce GCM attack at the bit-vector
level. Composing with Lean's proved bit reversal also gives a bijection from
transmitted 128-bit blocks to the field.
[`GF128Bytes.lean`](../lean/GF128Bytes.lean) proves that its recursive model is
exactly the ascending-index, sixteen-iteration numeric host loop, and that this
loop reads the bytes in reverse order, reverses each byte's bits, and equals the
whole-block reversal for every input. It also proves the actual eight-step
shift/OR `ReverseByte` loop in C# equals byte reversal for all 256 inputs, then
composes that loop with the sixteen-byte conversion. A Python test checks its
generated lookup table and inverse block conversion for every byte value.
[`Solution8_63.lean`](../lean/Solution8_63.lean) proves for any equal-length
GHASH block lists that the host-shaped ascending coefficient list evaluates
to the tag difference plus the GHASH difference. If both tags use the same
nonce mask, the true authentication key is a root.
[`GF128WordRoot.lean`](../lean/GF128WordRoot.lean) connects the bit-vector
Horner loop to polynomial evaluation and proves that complete factorization
returns a linear irreducible factor containing that key whenever the difference
polynomial is nonzero. Every EDF bucket is canonical, so the host-style raw factor array has
exactly two words and its constant word is the key. The executable
third-transcript selector returns that key when no other extracted candidate
has a consistent mask. For authentic abstract transcripts, any returned word
is the true key; a non-unique case returns `none`.
[`GF128OneBlockUnique.lean`](../lean/GF128OneBlockUnique.lean) further proves
that a chosen pair with identical AAD and length but distinct one-block
ciphertexts makes the difference polynomial nonzero and every consistent
candidate equal to the true key. The complete factor-and-select model then
returns it for any authentic third packet, with no statistical premise.
Python and C# now factor the multi-block demonstration polynomial, then use
the distinct one-block chosen pair to select its true root; the third packet
cross-checks the result. The same Lean module models this hybrid selection and
proves it returns the true key from authentic multi-block and chosen-pair
transcripts, assuming the nonzero multi-block polynomial and a correct field
inverse. Byte-array packing, full host control-flow refinement, and an
execution-budget proof remain open. The current third packet's
independent disambiguation power has not been formally established.

[`GF128Trace.lean`](../lean/GF128Trace.lean) proves that a 128-step
bit-vector squaring-and-XOR loop computes the field trace to `F₂`. It also
proves that the 128 single-bit word seeds map to the field power basis and
that at least one seed gives a nonzero trace product with any nonzero field
difference. The executable trace is also XOR-linear, so one of these seeds
gives different trace bits for any two distinct candidate roots. This is the
exact basis used to split linear factors in Challenge 63. [`GF128PolynomialTrace.lean`](../lean/GF128PolynomialTrace.lean) further
models the modular polynomial trace: evaluating its 128-step squaring loop
at any root equals the finite-field trace of the seed evaluated there. It
proves that one of the exact shifted-word seeds separates any two distinct
roots of the input polynomial, and that the gcd with the corresponding
trace polynomial retains one root while excluding the other. It further
proves that the resulting gcd has strictly intermediate degree for any
nonzero input with two distinct roots, and its modeled high-to-low 128-seed
scan returns a proper factor.
[`GF128WordPolynomial.lean`](../lean/GF128WordPolynomial.lean) maps
little-endian lists of 128-bit coefficients to Mathlib polynomials and proves
addition, multiplication and trailing-zero trimming preserve that meaning.
It models the Python/C# schoolbook multiplication loop with its exact
`n+m-1` zero buffer and `i+j` XOR updates, proving the resulting word list
denotes the product polynomial.
[`GF128Power.lean`](../lean/GF128Power.lean) proves the bit-word
square-and-multiply loop denotes finite-field exponentiation and that
raising a nonzero word to `2^128−2` denotes its reciprocal.
[`GF128WordDivision.lean`](../lean/GF128WordDivision.lean) proves that an
in-place row XOR and quotient coefficient update preserve the division
identity. It proves the top coefficient and degree of a canonical word list,
that the executable `2^128−2` inverse gives the exact leading-coefficient
quotient, and that one concrete division update strictly decreases the
remainder degree. It additionally proves canonical trailing-zero trimming,
the nonzero final word, and that the exact executable step using the two
last words shortens the remainder list. Its normalized, fuel-bounded
word-list division loop has a kernel-checked Euclidean identity, a final
remainder strictly shorter than the divisor, and canonical quotient and
remainder lists. If the divisor is known to divide the dividend, Lean also
proves the returned remainder is empty and the quotient is exact. [`GF128WordGCD.lean`](../lean/GF128WordGCD.lean) then
proves a fuel-bounded Euclidean loop preserves exactly the common divisors.
Its normalized result is canonical, monic when nonzero, and has the full
greatest-common-divisor divisibility property.
[`GF128WordSquareFree.lean`](../lean/GF128WordSquareFree.lean) proves the
odd-index word-list derivative denotes the polynomial derivative and that
coefficient-wise 127-squaring square roots reconstruct a polynomial whenever
all odd coefficients vanish. It also proves that the executable derivative
is empty exactly in that case, connecting the tested branch to the square-root
identity. For a nonzero polynomial the normalized reconstructed root is also
nonzero, providing the recursive branch's input precondition. The initial
gcd-with-derivative quotient and each Yun multiplicity-layer quotient are
proved exact. The executable Yun loop carries the nonzero division
preconditions, strictly decreases the combined normalized list length at each
nonconstant step, and emits only positive-degree monic factors with positive
multiplicities. Lean checks their canonical coefficient lists and excludes
zero and unit padding. The initial gcd quotient divides the polynomial
radical: Mathlib proves that the complementary `divRadical` factor divides
both the polynomial and its derivative, and our executable gcd is universal.
The radical is square-free, and every subsequent gcd and layer quotient
divides the current square-free remaining factor. Thus every emitted Yun layer
is square-free. Exact quotients preserve monicity; for a monic input, the
loop's returned terminal remaining coefficient list is exactly `[1]`. The
product of all multiplicity layers
times the terminal repeated part reconstructs the input.
The executable checked square-free recursion halves the degree of every
inseparable remainder, passes a strictly shorter monic input to each recursive
call, and doubles returned multiplicities. Lean proves that every successful
result reconstructs the original polynomial. The derivative-divisibility
invariant and coprimality of the two Yun quotients prove that the terminal
repeated part has zero derivative, so this check never fails for a valid monic
input. The checker therefore always returns a reconstructing result with
positive-degree monic, square-free factors and positive multiplicities.
An additional executable validator computes the proved word-list gcd of each
factor with its derivative. If all gcds are `[1]`, Lean proves that every
factor in the returned certificate is square-free, alongside reconstruction,
monicity, positive degree, and positive multiplicity. Over this finite field,
Lean proves the test is complete as well as sound; the radical invariant proves
that it accepts every nonzero monic input. [`GF128WordFrobenius.lean`](../lean/GF128WordFrobenius.lean)
models the distinct-degree phase's concrete word-list schoolbook square,
Euclidean remainder, repeated 128-square Frobenius step, and XOR-with-`X`
difference. Lean proves the result congruent to `X^((2^128)^d) - X` modulo
the input polynomial. The proved word-list gcd therefore contains an
irreducible factor exactly when that factor divides the input and its degree
divides `d`; once prior buckets establish a minimum degree of `d`, this is
exactly the degree-`d` bucket. A verified state transition divides out that
bucket and advances the minimum degree by one while preserving monicity,
square-freeness, and exact reconstruction. Certified square-free layers feed
directly into this DDF state. An arbitrary fixed number of rounds reconstructs
the original input from its buckets and final remainder. After at most the
input degree in rounds, the monic remainder must be `[1]`; every raw bucket is
monic and square-free, and each of its irreducible factors has exactly the
bucket's recorded degree. If the nonunit remainder has degree below twice the
next bucket index, Lean proves it is irreducible, justifying the host's early
stop. [`GF128WordTrace.lean`](../lean/GF128WordTrace.lean) proves that the
word-list modular trace loop evaluates to the absolute field trace in every
irreducible quotient of the modulus, for any factor degree. Distinct
equal-degree irreducible components admit an exact seed from the host's
finite coefficient-monomial scan: a positive power below the modulus degree
and one of the 128 one-bit coefficients. The proof combines nondegeneracy of
the absolute trace, Euclidean reduction to the bounded power range, equality
of constant traces in equal-degree extensions, and linearity over the 128-bit
coefficient basis. For that scanned seed, Lean proves the executable modular
trace loop has opposite binary values in the two quotients and its executable
monic Euclidean gcd has strictly intermediate degree.
[`GF128WordEDF.lean`](../lean/GF128WordEDF.lean) implements the finite scan
in the exact host order using the same coefficient-list length test, proves
that test equivalent to the mathematical proper-degree condition, and
certifies that executable
long division yields two strictly smaller monic, square-free buckets with the
same irreducible component degree. Its degree-bounded, executable recursive splitter returns
only irreducible leaves whose product reconstructs the input bucket.
[`GF128WordFactorization.lean`](../lean/GF128WordFactorization.lean)
executes exhaustive DDF rounds and the deterministic EDF splitter for each
nonunit bucket. Its word-list-length branch skips unit buckets, and its
degree-bounded result contains only irreducible leaves whose product is the
monic square-free input.
[`GF128WordFullFactorization.lean`](../lean/GF128WordFullFactorization.lean)
executes checked square-free decomposition, DDF and EDF for every nonzero
word polynomial. Lean proves that the original leading scalar times positive
powers of its returned irreducible factors reconstructs the input. Refinement
of the Python/C# arrays, field operations, shortcut branches, DDF stopping
flow and full attack control flow to this executable Lean model remains open.

Reference: [*Handbook of Finite Fields*, irreducibility criterion, §11.3.10](https://archive.ymsc.tsinghua.edu.cn/pacm_download/672/12637-dingjt-p2.pdf).
