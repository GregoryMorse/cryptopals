# Complete Elkies fixed-root power and gcd

Source checkpoint: **2026-11-05**, Lean **4.35.0-rc3**. Package
**A6d.2e.3e.2c is source-closed in 106 endpoints across eleven modules**.
All sources compile with zero diagnostics. Exact-name inspection permits
only `propext`, `Quot.sound` and `Classical.choice`. The
[self-contained receipt](benchmarks/sea-elkies-fixed-root-source-checkpoint.json)
retains source/prerequisite/control hashes, individual compiler evidence,
exact theorem names and axiom sets, query hashes and memory-limit evidence.
Aggregate query sources were removed after hash/name/axiom verification;
individual audit sources remain. Combined Lake publication is pending.

Source caps: 100 source endpoints at 2048 MiB; 6 source endpoints at 3072 MiB. Axiom inspections: 69 exact-name queries at 2048 MiB; 19 exact-name queries at 2048 MiB; 18 exact-name queries at 3072 MiB.
The recorded 2 GiB limit attempt concerns the complete original-curve
composition. Caps in the table describe actual successful source checks;
existing prerequisite caps are unchanged.

| Source module | Endpoints | Successful source cap, MiB |
| --- | --- | --- |
| `SEAElkiesFixedInput` | 8 | 2048 |
| `SEAElkiesFixedPowerWork` | 13 | 2048 |
| `SEAElkiesFixedNegationWork` | 9 | 2048 |
| `SEAElkiesFixedAddWork` | 17 | 2048 |
| `SEAElkiesFixedDifferenceWork` | 8 | 2048 |
| `SEAElkiesFixedGcdWork` | 7 | 2048 |
| `SEAElkiesFixedRootWork` | 7 | 2048 |
| `SEAElkiesFixedRootMeaning` | 14 | 2048 |
| `SEAElkiesFixedArrayMeaning` | 5 | 2048 |
| `SEAElkiesFixedPrefixWork` | 6 | 3072 |
| `SEAElkiesFixedPrefixMeaning` | 12 | 2048 |

## Actual arithmetic schedule and complete costs

The monic input certificate comes from the preceding executed relation
specialization. Its literal top one derives the low-prefix/one divisor
decomposition. Widths, canonical cells and bit sizes follow from the
original p and ell. No root or irreducibility condition is assumed.

Binary powering computes `X^p mod F` through the actual normalized
convolution and manual long division. Every multiplication recomputes its
leading-coefficient inverse, including when the leading coefficient is
one. The final discarded square remains executed and priced. Exact
round/call counts and complete p/ell budgets are proved for both host
policies. The output is a normalized canonical remainder of degree below
the original modulus degree.

The source next negates literal X and performs padded addition. Negation,
raw addition operands, each signed field normalization, counter controls,
trailing-zero scans and output copying are charged separately. C#'s
conditional signed-remainder correction is retained; it is distinct from
the eta generator's unconditional two-remainder convention. Source array
erasure, canonicality and exact polynomial meaning are proved.

The complete Euclid chain uses the actual manual inverses and shrinking
remainder ranks. Its cost projects only the plain source gcd's division
work; proof-only extended-coefficient machinery is not charged as a source
execution. Final monic normalization still executes its inverse and
convolution when the original right input is empty. Its complete budget,
canonicality and sharp output width are derived.

## Exact finite-field root filter

The computed gcd divides both F and `X^p mod F-X`. Polynomial division
reconstruction therefore proves it divides **`X^p-X`**. Since F is nonzero,
the monic gcd is nonzero too. The Frobenius polynomial is separable and
splits over the prime field, so the returned filter is squarefree and
split. Its field roots are **exactly** those of F; repeated fiber roots are
removed. The distinct-root count equals the returned degree and is at
most ell+1. These are symbolic finite-field theorems, with no sampled
curve, root list, splitting type or probabilistic assumption.

Canonicality and monicity derive the literal leading integer one. The
array length equals polynomial degree plus one. Thus a length-two result
has exactly `[c,1]`, and a length-three result exactly `[c,b,1]`. The
constant-one/no-root and larger-degree cases remain possible; this stage
does not assume the source will reach one of its extraction branches.

## Complete prefix from original curve inputs

`SEAElkiesFixedPrefixWork.complete_cost` takes the prime field p,
arbitrary auxiliary input, original signed curve coefficients, coefficient
route, verification count and Newton order. It composes the preceding
complete relation prefix and every fixed-root operation above. The array
certificate is constructed from the actual preceding return, rather than
supplied independently. All earlier argument-failure and deferral outcomes
are preserved exactly by result erasure.

Accepted results give the root filter of the universal eta fiber at the
computed j-invariant, and hence at the original curve's proved field j
formula. They derive canonical field-size cells, bounded array length,
monicity, squarefreeness, splitting, degree/root-count bounds and the
literal linear/quadratic shapes. Returned arrays agree literally across
Python/C#, integer/reduced coefficient routes and both Newton orders at
a shared verification count.

## Remaining exits

1. **3e.2d:** complete linear/quadratic extraction, raw discriminant,
   bounded manual square root and all nonsquare/exhaustion prefixes,
   both signs, each separate inverse of two, deduplication/sorting,
   unsupported degrees and every rejection branch.
2. **3e.3:** each regular proposal, actual kernel construction, separate
   Vélu tuple check, checked eigenvalue and final inverse/trace, including
   rejected/discarded candidates.
3. **3e.4:** full parent root loop, exceptions and fallback composition.

Complete parent Elkies, Atkin arithmetic, SEA controller/fallback,
auxiliary-prime bounds and final asymptotics remain open: five coarse
mathematical gates. Native capacity domains remain separate. This package
makes no protocol/recovery change or literal AST/compiler/library/
allocator/wall-time or whole-challenge probability claim.
