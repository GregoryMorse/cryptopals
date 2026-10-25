# Polynomial-factorization loop refinement

This is pure mathematical task M07 in [the ordered queue](MATHEMATICAL_GAPS.md).
Existing `GF128WordSquareFree`, `GF128WordFrobenius`, `GF128WordEDF` and
`GF128WordFullFactorization` already prove the finite factorization theory.
The remaining work identifies the optimized coefficient-list loops with
those programs; protocol, authentication and recovery behavior are separate.

| Subgate | Endpoint | State |
|---|---|---|
| M07.1 | Unique canonical coefficient lists, unit guards, congruent gcds and cached Frobenius arithmetic. | **Closed.** Eighteen exact endpoints pass fresh builds and standard-only axiom queries at 2 GiB. |
| M07.2 | Actual cached DDF branches, early stopping, classified nonunit buckets and finite completion. | **Closed.** Forty-one endpoints prove the source-shaped controller, output order, exact division guards and checked input branches. |
| M07.3 | Fast-prefix EDF splits, complete first-match trace fallback, recursive product/irreducibility and finite work. | **Closed.** One hundred endpoints cover M07.3a, M07.3b and M07.3c on certified EDF buckets. |
| M07.4 | Yun word guards, inseparable recursion, multiplicity/order preservation and full pipeline composition. | **Closed.** The 223 endpoints cover recursive layers, the optimized core, public boundary/order, exact exponents and the sound manual postcondition checker. |

`PolynomialWordCanonical` proves that canonical coefficient lists have
unique polynomial meaning, including exact zero/unit tests. Modulus
congruence gives identical monic gcd lists. Division by the unit preserves
the canonical input list.

`DdfCachedArithmetic63` proves initial cache correctness, modular powering,
the complete squaring update and reduction after a modulus change. The
cached gcd equals the freshly recomputed degree bucket as a coefficient
list. The arithmetic lemma is proved for a symbolic field width and then
instantiated at 128, avoiding evaluation of a concrete squaring loop in
the proof's type-conversion work. No supplied cache correctness is assumed
for initialization; later states must derive it from these update lemmas.

`DdfCachedState63` computes the actual cached gcd, skips a unit gcd,
otherwise performs exact division and reduces the cache modulo the quotient.
Its proof fields derive the next invariant from these computed values.
The state erases to the already-proved fresh degree-bucket step; cache
correctness is initialized and preserved rather than supplied as an oracle.

`DdfCachedLoop63` implements the source guard `2*d <= coefficient_count-1`,
omits unit buckets, increments the degree index and emits the final
nonunit tail. The measure `coefficient_count - degree_index` strictly
decreases at every iteration. It proves exact product reconstruction,
bucket monicity/square-freeness/classification, complete stopping and an
irreducible tail. The computed report retains the actual iteration count.

`DdfCachedResult63` proves strictly increasing output degree labels and a
bound of the input degree on iterations. Its derivative-gcd input check
accepts every square-free input and rejects exactly the nonsquare-free
cases on the nonzero monic canonical domain. `DdfCachedExactDivision63`
proves that the actual cached gcd divides the current input and that
the source's empty-remainder check always accepts its nonunit division.
No successful factor-search or precomputed output list is a premise.

`EdfProperGcd63` constructs both actual child buckets from a computed
proper gcd, using manual exact division. It derives square-freeness,
classification, coprimality, the degree sum and strict child descent.
The seed-first gcd order used in both implementations is proved equivalent.

`PolynomialWordPower63` proves the manual binary multiply/remainder loop,
canonical output, quotient congruence and evaluation at every modulus root.
For an exponent below `2^b` it uses at most `b` iterations and `2*b`
polynomial multiplications, including the final unconditional squaring.

`EdfCubicIdentity63` derives each component's cardinality and the computed
exponent identity `3*((2^(128*d)-1)/3)=2^(128*d)-1`. The preliminary unit
gcd proves the seed is nonzero in every component, so the computed power
cubes to one. The subsequent gcd selects exactly the components where the
power equals one. The eight source seeds use binary coefficient words,
not natural-number casts into a characteristic-two field.

`EdfLinearScan63` proves the separate linear path: eight mixed seeds then
the 128 descending-bit coefficient multiples of **X only**. Separation
follows by applying the component theorem to the degree-two product of two
distinct linear factors. First-match behavior, complete separation,
exhaustion iff irreducibility and the 136-attempt bound are proved.

`EdfFastPrefix63` follows the preliminary gcd, properness test, unit guard
and conditional cubic attempt for each of the eight seeds. It stops on
the first successful attempt, uses at most 16 gcd tests/eight powers,
and has at most `1024*d` power-loop iterations and `2048*d` polynomial
multiplications per node. These deterministic seeds receive no randomized
Cantor–Zassenhaus success probability.

`EdfSource63` composes coefficient-count dimension checks, the degree base
case, the specialized linear scan, the guarded cubic prefix and complete
higher-degree trace fallback. Its actual left-then-right recursion is
well founded by strict child degrees. The output is irreducible, monic,
canonical and of the recorded degree; its product is the original bucket.
If there are `k` leaves, `k*d=n` and the split count is exactly `k-1`.
`EdfWork63` identifies the counted fallback with the exact first-match scan,
proves its length `128*(n-1)`, and bounds whole-tree gcd tests by
`(n-1)*(136+128*n)`. These are operation counts, not runtime predictions.

The domain is a nonzero monic canonical square-free bucket with positive
recorded degree and every irreducible factor of that degree. Optimized
DDF supplies exactly this invariant. No successful split, factor list or
stochastic assumption is supplied to the EDF algorithm.

`YunSource63` identifies the word-level unit guard with the polynomial
degree stop. It initializes and preserves canonical, monic, square-free
remaining states and the derivative-divisibility invariant; all actual
divisions are exact. Its counted source loop equals `yunLoop`, emits only
nonunit layers, strictly increases their multiplicities, reaches exactly
`[1]`, and takes at most the input degree in rounds.

`YunSeparation63` proves the emitted layers pairwise coprime and coprime to
the terminal residual square. `PolynomialEvenCoefficients63` identifies
the actual indexed odd check and even-coefficient square-root list, using
127 field squarings per selected coefficient. The terminal check always
passes; no success premise or precomputed root is supplied.

`StableMultiplicitySort63` implements manual stable insertion sorting.
It preserves the exact permutation, product and every equal-key subsequence.
`SquareFreeSource63` composes the computed Yun loop, explicit square check,
smaller indexed root, recursive multiplicity doubling and stable sorting.
It proves exact reconstruction, positive canonical monic square-free layers,
pairwise coprimality, increasing multiplicity order, at most `2*n` total Yun
rounds, and square-root depth bounded by the bit length of input degree.

`SquareFreeDegreeBudget63` identifies the source's coefficient-count
multiplicity weight with polynomial degree. There are at most `n` layers;
the actual unsorted candidates and complete manual stable-sort recursion
use at most `2*n^2` comparisons. The recurrence permits at most `3*n+1`
gcd calls and `5*n+1` exact divisions, counting an initial call at every
recursive level. These are manual operation counts, not native sort timings.

`PolynomialFactorPipeline63` runs optimized cached DDF and source EDF over
every computed layer. The irreducible factors retain their actual source
multiplicities, are pairwise coprime, and reconstruct every canonical monic
nonzero input. Every factor is traced to a particular computed layer that
it divides. The public boundary, final ordering and postcondition checker
are composed with this core by the following endpoints.

`PolynomialNormalization63` composes manual trim/monic inverse/scaling
with the core, restores the exact original leading word, and reconstructs
with repeated schoolbook multiplication. Zero is rejected exactly; the
actual coefficient-count constant branch returns only the leading scalar.
All nonzero raw lists, including trailing zero coefficients, are covered.

`FixedWidthRadixOrder63` proves positional digits preserve numeric and
lexicographic order. `PolynomialHexOrder63` instantiates the result at 32
lowercase hexadecimal digits per 128-bit word, with a kernel-checked
alphabet. Fixed width preserves leading zeros. Python degree/coefficient
tuple order and C# coefficient-count/hexadecimal ordinal order agree on
nonempty factor lists. `PolynomialFinalSort63` implements manual stable
final sorting, preserving every entry/exponent, product and equal-key
subsequence. The result has both host orders and exact word reconstruction.

`PolynomialMultiplicity63` proves each reported exponent equals algebraic
multiplicity, equivalently `f^k` divides the input exactly when `k <= m`.
Factors do not repeat. Every monic irreducible divisor occurs as one unique
coefficient-list/exponent pair; arbitrary irreducibles are covered up to
association. This uses the computed output and its proved coprimality.

`TrialPrimeDivisors63` follows the shrinking remainder and increasing trial
divisor, removing all repeated powers. It returns exactly the prime divisors
of the degree; its proof invariants are erased, not primality-library calls.
Python's multiplication guard and C#'s division guard are equivalent.
`RabinCached63` derives every cached Frobenius state, gcd screen and final
list equality from manual arithmetic and uniqueness of reduced canonical
representatives. `RabinSource63` proves the complete source Rabin criterion
in both directions. Its counted early stopping takes at most `n` Frobenius
rounds, `n` gcd tests and `128*n` modular squarings.

`PolynomialPostcondition63` composes leading-word equality, the actual
shrinking degree budget, canonical/monic checks, manual Rabin testing and
manual reconstruction. The checker is sound and accepts the computed result.
Python's trimmed-input contract and C#'s extra canonical-input guard are
both proved. `complete_nonzero` exposes the actual returned result with
accepting certificate, exact word reconstruction, canonical monic
irreducibles, exact exponents and both final orders.

The mathematical pipeline is total: `factor_rejects_iff` states that no
result is returned exactly for the zero polynomial. Thus missing output
on valid nonzero input is impossible, without a stochastic hypothesis.
This algebraic totality does not assert a packet/key recovery distribution.
Native runtime/library implementation checks and source GHASH adapters
belong to the separate repository release/delegation gates.

## Verification

All **382** polynomial endpoints (59 DDF, 100 EDF, 96 Yun/core and
127 public-boundary/order/Rabin/checker endpoints) pass source/audit
builds with zero diagnostics and standard-only axiom queries. The combined
gate passes **2,342 exact endpoints** over **901 local modules**;
all **908** audit source pins match. Every new target and every
axiom-query process use `-M 2048` on Lean 4.35.0-rc3.

The [DDF receipt](benchmarks/ddf-cached-polynomial-proofs.json),
[EDF receipt](benchmarks/edf-source-polynomial-proofs.json),
[Yun/pipeline receipt](benchmarks/yun-squarefree-polynomial-proofs.json),
[complete polynomial receipt](benchmarks/complete-polynomial-proofs.json) and
[complete mathematics receipt](benchmarks/mathematics-first-proofs.json)
record exact theorem names, axiom dependencies and input hashes.

| Source | Exact endpoints |
|---|---:|
| PolynomialWordCanonical | 10 |
| DdfCachedArithmetic63 | 8 |
| DdfCachedState63 | 13 |
| DdfCachedLoop63 | 17 |
| DdfCachedResult63 | 7 |
| DdfCachedExactDivision63 | 4 |
| EdfProperGcd63 | 9 |
| PolynomialWordPower63 | 16 |
| EdfCubicIdentity63 | 19 |
| EdfLinearScan63 | 16 |
| EdfFastPrefix63 | 11 |
| EdfSource63 | 16 |
| EdfWork63 | 13 |
| YunSource63 | 22 |
| YunSeparation63 | 5 |
| PolynomialEvenCoefficients63 | 8 |
| StableMultiplicitySort63 | 12 |
| SquareFreeSource63 | 21 |
| SquareFreeDegreeBudget63 | 13 |
| PolynomialFactorPipeline63 | 15 |
| PolynomialNormalization63 | 21 |
| FixedWidthRadixOrder63 | 7 |
| PolynomialHexOrder63 | 16 |
| PolynomialFinalSort63 | 18 |
| PolynomialMultiplicity63 | 11 |
| TrialPrimeDivisors63 | 15 |
| RabinCached63 | 9 |
| RabinSource63 | 12 |
| PolynomialPostcondition63 | 18 |

The checker derives three disjoint query families from the local import
graph: symbolic mathematics, numerical LLL and binary-field arithmetic.
Every expected theorem is queried exactly once, every actual Lean exit/log
is retained, and all pinned source hashes match before/after the audit.

## Closure and next mathematical task

M07.1–M07.4 are closed for the mathematical domains stated above. All
29 source modules and their exact endpoint audits pass fresh builds and
standard-only axiom queries at the stated compiler cap. No successful
factor search, irreducibility oracle, cached factor list or stochastic
splitter assumption is supplied to the completed route.

M08 is also closed; see its [selected-window proof map](PACKED_BINARY_WINDOWS.md).
M10 is also closed; see [the affine solver map](AFFINE_SOLVER_LOOPS.md).
Next is **M11: bounded coordinate/group tables** in the
[mathematical queue](MATHEMATICAL_GAPS.md). Mixed challenge/protocol
and host/runtime adapters remain separately delegated.
