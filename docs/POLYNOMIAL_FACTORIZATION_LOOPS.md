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
| M07.3 | Fast-prefix EDF splits, complete first-match trace fallback, recursive product/irreducibility and finite work. | Open. |
| M07.4 | Yun word guards, inseparable recursion, multiplicity/order preservation and full pipeline composition. | Open. |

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

## Verification

All **59** new endpoints pass source/audit builds with zero diagnostics
and standard-only axiom queries. The combined gate passes **1,499 exact
endpoints** over **718 local modules**; all **725** audit source pins match.
Every new target and every axiom-query process use `-M 2048` on Lean
4.35.0-rc3. The [DDF receipt](benchmarks/ddf-cached-polynomial-proofs.json)
records every theorem and its axiom dependencies; the
[full receipt](benchmarks/mathematics-first-proofs.json) records the complete
mathematics gate.

| Source | Exact endpoints |
|---|---:|
| [PolynomialWordCanonical](../lean/PolynomialWordCanonical.lean) | 10 |
| [DdfCachedArithmetic63](../lean/DdfCachedArithmetic63.lean) | 8 |
| [DdfCachedState63](../lean/DdfCachedState63.lean) | 13 |
| [DdfCachedLoop63](../lean/DdfCachedLoop63.lean) | 17 |
| [DdfCachedResult63](../lean/DdfCachedResult63.lean) | 7 |
| [DdfCachedExactDivision63](../lean/DdfCachedExactDivision63.lean) | 4 |

Loading all numerical LLL and binary-field certificates into one query
exceeded 2 GiB. The checker now derives three disjoint query families from
the actual local import graph: symbolic mathematics, numerical LLL and
binary-field arithmetic. It checks each expected theorem name exactly
once, preserves each actual Lean exit/log and verifies all source hashes
before/after. This is a complete aggregate audit, not a sampled theorem
selection or a higher-memory exception.

## Remaining steps in order

1. **M07.3a:** construct both exact EDF child buckets from any computed
   proper gcd; prove manual binary polynomial modular powering and its
   bit-length iteration bound for the eight cubic-residue seed attempts.
   Derive the computed exponent's cubic identity in each finite component
   when the preliminary seed gcd is a unit. The actual eight seeds are
   deterministic, so a uniform-random splitter bound cannot be assigned
   to them; complete fallback must supply the success guarantee.
2. **M07.3b:** prove the actual linear-factor scan of eight mixed seeds
   followed by the 128 coefficient-basis seeds, with first-match semantics.
   Its complete fallback uses power **one**; do not substitute the larger
   all-monomial scan used for higher-degree buckets.
3. **M07.3c:** compose dimension/base-case guards, fast-prefix attempts,
   complete trace fallback and strict recursive child degrees, with exact
   factor products, irreducibility and finite split/work bounds.
4. **M07.4:** identify Yun's word-level unit guards and inseparable
   recursion; retain multiplicities, ordering and required coprimality,
   then compose the actual square-free/DDF/EDF pipeline and normalization.

Protocol returns, authentication selection and cryptographic distribution
claims remain separately delegated.

M07.3a source checkpoint: `EdfProperGcd63` adds eight endpoints deriving
actual exact child buckets, their coprimality and the complete proper-gcd
guard. `PolynomialWordPower63` adds sixteen endpoints for the manual
binary modular-power loop, its quotient/evaluation semantics, canonical
output, and exponent-bit iteration/multiplication bounds. All bodies
compile with zero diagnostics at 2 GiB. The component cubic identity and
expanded axiom audit remain pending for this subgate.
