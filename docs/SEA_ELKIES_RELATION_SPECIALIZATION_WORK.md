# Parent Elkies relation and complete specialization

Source checkpoint: **2026-11-05**, Lean **4.35.0-rc3**. Packages
**A6d.2e.3e.2a** (both relation coefficient routes) and **3e.2b** (complete
specialization) are source-closed in **85 endpoints across ten modules**.
Every source has zero diagnostics. Exact-name inspection permits only
`propext`, `Quot.sound` and `Classical.choice`. The
[self-contained receipt](benchmarks/sea-elkies-relation-specialization-source-checkpoint.json)
retains compiler evidence, source/prerequisite/control hashes, all theorem
names and exact axiom sets, query hashes, caps and the intermediate memory
limit evidence. Aggregate query sources were removed after hash/name/axiom
verification; individual audit sources remain.

Memory: 79 source endpoints at 2048 MiB; 6 source endpoints at 3072 MiB. Axiom inspections: 70 exact-name queries at 2048 MiB; 15 exact-name queries at 3072 MiB.
The complete prefix exceeded the 2 GiB limit even with imported
computations kept opaque; the recorded exception covers that composition.
No larger allowance is inferred for the remaining arithmetic sources.
This source checkpoint does not claim the pending combined Lake audit.

| Source module | Endpoints | Successful source cap, MiB |
| --- | --- | --- |
| `SEAElkiesRelationInput` | 6 | 2048 |
| `SEAElkiesRelationWork` | 11 | 2048 |
| `SEAElkiesSpecializeRowWork` | 12 | 2048 |
| `SEAElkiesSpecializeHeader` | 4 | 2048 |
| `SEAElkiesSpecializeRowsWork` | 10 | 2048 |
| `SEAElkiesSpecializeWork` | 10 | 2048 |
| `SEAElkiesGeneratedSpecializationWork` | 7 | 2048 |
| `SEAElkiesSpecializationMeaning` | 10 | 2048 |
| `SEAElkiesRelationPrefixWork` | 6 | 3072 |
| `SEAElkiesRelationPrefixMeaning` | 9 | 2048 |

## Derived relation domain and actual generator

The prelude supplies `ell<p`, auxiliary primality and `3≤ell`. Because p
and ell are odd primes, the stronger **`ell+1<p`** follows. Thus every
positive Newton denominator through ell+1 is coprime to p. The source
generator's own level validation and eager denominator scan are still
executed and priced; previous validation is not used to skip either call.

Both integer/reduced coefficient routes and series/polynomial Newton
orders use the complete existing generator. Its original-parameter budget
covers denominator rejection too. On the reached parent domain, it is
proved to return. Row count, trimmed widths, unreduced signed coefficient
heights, metadata and the literal leading row `[1]` are derived. Exact
integer norm cells and canonical finite-field cells agree with the
universal theory. Trimming and outer reversal preserve the incoming
coefficient-height envelope. No generated relation or output-bound
witness is supplied by a caller.

## Complete Horner specialization

Each Y row is evaluated backward by modular Horner steps. The proof keeps
its original coefficient index, derives canonical accumulators from each
executed reduction and bounds the multiplication and addition **before**
normalization. It retains Python's Euclidean remainder and C#'s two signed
remainders with the intervening addition. Public small-field and
coefficient-field compatibility guards precede all rows. Incompatible
metadata rejection, counters, buffer growth and the final output copy are
included in the complete bound.

Every row specializes to its actual integral norm polynomial. Choosing
the already-constructed primitive root and deriving all denominator
conditions connects those rows to the proved universal Newton recovery.
Reassembly proves the actual array denotes
`SEAEtaUniversalNewton59.fiber ell verification j`. The literal top
coefficient is one, and length is exactly ell+2, yielding monicity and
degree ell+1 independently of root existence or splitting type.

## Complete original-curve prefix

`SEAElkiesRelationPrefixWork.complete_cost` takes the prime field p,
arbitrary auxiliary input and original signed curve coefficients,
coefficient route, verification count and Newton order. Argument failure,
singularity, ordinary deferral and readiness remain distinct outcomes.
Reached auxiliary primality, characteristic domain and j size follow from
the executed prelude. The complete bound adds that prelude, the fresh
generator and the complete specializer, using original-input envelopes.

Accepted prefix results derive the field j formula, ellipticity,
nonzero a/b, nonspecial j, exact universal fiber, canonical coefficient
array and monic degree. At a shared verification count, the same original
curve inputs give the same field j. Canonicality upgrades the common fiber
identity to **literal returned-array equality** across Python/C#, integer/
field coefficient routes and both Newton orders. This comparison is for
accepted results; it does not assume a selected root or a favorable
subsequent isogeny route.

## Remaining mathematical exits

1. **3e.2c:** execute and price the fixed-root polynomial power, subtraction/
   addition and complete gcd from these derived monic input bounds.
2. **3e.2d:** complete linear/quadratic extraction, bounded manual square
   root, both signs, each separate inverse of two, deduplication/sorting,
   unsupported degree and all failure/exhaustion prefixes.
3. **3e.3:** each regular proposal, constructed kernel, separate Vélu tuple
   check, checked eigenvalue and final inverse/trace, including failures.
4. **3e.4:** complete parent root loop and exception/fallback composition.

The full 3e.2 gate, parent Elkies attempt, Atkin arithmetic, SEA controller/
fallback, prime bounds and final asymptotics remain open. There are five
coarse mathematical gates. Native machine-capacity domains remain
separate; no literal compiler, AST, library, allocator or wall-time claim
is made. No protocol/recovery implementation or whole-challenge
probability claim is changed by this deterministic mathematics package.
