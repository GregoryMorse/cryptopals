# Schoof, SEA and eta paper scope

R10.4c.2 is **open**. The reviewed matrix covers P28, P29, P30 and
P30a in 26 result bundles, presently naming 412 declarations in 70
modules. The matrix is not an acceptance receipt. A required P29 result
needs an additional mathematical proof before this unit can close.

The existing complete counters, original-input finite prices and
complexity results remain accepted on their stated domains. This audit
does not reopen them merely because a named paper consequence is missing.
It does not establish a new native/oracle guarantee.

## Checked source and name evidence

The [scoped checkpoint](benchmarks/curve-paper-scope-audit-checkpoint.json)
passes all 412 mapped names: **314 fresh exact-name queries** in four
disjoint batches of 59, 101, 71 and 83, plus **98 exact names reused from
pinned accepted receipts**. Only standard Lean axioms occur. This is not
a fresh combined source build or a new publication count; baseline stays
8,691 until R11.

Two existing differential modules missing from the selected accepted
source graph now compile with zero diagnostics. All other selected local
sources reuse accepted checks by exact hash. Source and import-closure
pins, every exact declaration block, primary review and failed attempts
are retained. No native code ran or changed, and protected hashes match.

The two source passes total 113.828 compiler seconds; the four final name
queries total 148.988 compiler seconds. These exclude setup/hash checking,
failed attempts and waiting and are not measured focused development time.
Both sources and queries 1/4 use `-M2048`. Queries 2/3 require `-M3072`
after their own retained exact-source interpreter failures at 2048.
The OS job ceiling is separately 6144 MiB, with final query peaks between
4755.941 and 5636.012 MiB of committed job memory. The first differential
source has retained 2048/3072 MiB OS import failures; its actual-source
consumer passes with the larger headroom. No compiler remains live.

The first joined query exposed an existing external private data file
omitted by merged public import configurations. Its failure is retained.
Supplying only that required existing file and querying uncovered names
avoids the unnecessary all-private-data configuration. No external package
was altered, and no mathematical source was weakened. The failed full
query is provenance, not an accepted build target.

## Exact required repair: P29-R1

Schoof 1995, section 6, Proposition 6.3, printed page 240, relates the
number of irreducible factors to the Legendre symbol of the determinant.
The [primary review](../outputs/research/mathematics/curve-primary-formula-review.json)
records the inspected page and the downloaded paper's SHA-256 hash.

The required paper statement is `(-1)^s = (p/ell)`, where `ell` is odd,
different from the field characteristic, and `s` is the complete factor
count in the stated ordinary/nonspecial modular fiber. Its mathematical
core is more general:

```text
ell is an odd prime, g is an invertible 2 x 2 matrix over F_ell;
sigma_g is its actual permutation of all ell+1 projective lines;
s is the number of cycles of sigma_g, INCLUDING fixed points.

sign(sigma_g) = Legendre_ell(det(g)) = (-1)^s.
```

The scalar, repeated-eigenvalue, split and nonsplit cases all belong to
this core statement. In particular, counting only nontrivial cycles is
wrong: `cycleType` omits fixed points and needs an explicit correction.
The final finite-field fiber theorem must identify the actual root
Frobenius permutation with this projective action before interpreting
`s` as a polynomial factor count. It must preserve the implementation's
whole-fiber unit, multiplicity and exceptional-input domains.

The inspected `SEAAtkinCandidateScan` proves exact companion-order tests
and retention of the true trace. `SEAAtkinTraceSign59` preserves both
trace signs. `SEAAtkinCandidateLegendreMeaning` proves the discriminant
Euler test. These statements do **not** by themselves give the
factor-count/determinant-character identity. No such identity was found
in the searched SEA source families or the current mapped declarations.
This is an evidenced scope-proof gap, not a demonstrated paper erratum
or a counterexample to either complete counter.

## Ordered repair rounds and exact stopping points

These are three internal repair rounds inside pending work unit
R10.4c.2. They add no acceptance exit and do not authorize skipping O2/O3.
Allowance: **3-6 focused hours plus builds**, low confidence; reforecast
after R1.1. This is a planning reserve, not measured work or a deadline.

| Round | Concrete work | Required exit | Allowance |
| --- | --- | --- | ---: |
| R1.1 | Construct the genuine projective permutation from a matrix and its inverse. Prove its sign equals the quadratic character of the determinant for every invertible matrix over every odd prime field. A homogeneous Vandermonde/bracket product or a complete elementary-matrix decomposition is an acceptable proof route. | General sign/determinant theorem, exact action correspondence, standard-axiom query and source receipt. No finite-prime table or supplied sign law. | 1.5-3 h |
| R1.2 | Prove permutation sign equals `(-1)^s` for the full cycle count on an even-size projective line. Include scalar/fixed, repeated-eigenvalue, split and nonsplit cases. Connect Frobenius root cycles to complete irreducible factor count on the actual admissible fiber. | Factor-count parity theorem with complete factorization, separability/multiplicity and fiber-equivariance premises stated and supplied by their actual consumers. | 1-2 h |
| R1.3 | Join determinant=`p mod ell`, actual torsion action and the guarded generated fiber. Add exact declarations to P29-02, rerun the affected source/name checks, then finish O2/O3 and accept the four-paper manifest. | All required P28/P29/P30/P30a subrows accepted; unchanged prior constructions reused by hash; parent gate remains open until this passes. | 0.5-1 h |

Useful existing inputs are `SEAPrimeProjectiveLines`,
`SEAAtkinProjectiveCoordinate`, `SEAAtkinOrder`, `SEAPrimeActualTrace`,
`SEAAllAcceptedKernelBijection59`, `SEAComputedSubgroupFrobenius59`,
`SEAAtkinFiberToTrace` and the complete Atkin source receipts.
Mathlib supplies permutation sign/cycle-type and finite-field arithmetic.
The initial source search found no ready sign/determinant theorem to
reuse. Reuse a precise theorem if subsequent inspection finds one;
do not infer its absence from filenames alone.

R1.1 should first state the general theorem and select the shortest
complete proof route. Freeze each compiler's source/import closure.
Mechanical transport uses medium reasoning; the new invariant merits
deeper analysis. One owned compiler at a time, no subagents or native
challenge executions, and no new export are part of this task.

### R1.1 proof route selected for formalization

Use the existing convention `some r -> (r,-1)` and `none -> (1,0)`.
First make the actual matrix action a permutation, using the inverse
matrix and the proved uniqueness of normalized projective coordinates.
Prove composition before using the sign homomorphism.

1. The upper unipotent `U(t)` acts by `r -> r-t` and fixes infinity.
   Its `ell`th power is identity. Since `ell` is odd and sign has order
   dividing two, its sign is one. The same argument applies to the lower
   unipotent `L(t)`.
2. For nonzero `u`, multiplication on the finite field has sign equal to
   `u^((ell-1)/2)`. Prove this using the nonzero Vandermonde determinant
   of an enumeration of **all** field elements: permuting the rows
   multiplies it by permutation sign, whereas scaling every entry by `u`
   multiplies it by `u^(ell*(ell-1)/2)`. The latter equals
   `u^((ell-1)/2)` because `u^ell=u`. Cancel the determinant and use the
   odd-characteristic embedding of the two integer signs. This supplies
   the needed Zolotarev specialization; a finite-prime table cannot replace it.
3. `D(a,d)` acts by multiplication by `a/d` with infinity fixed. Euler's
   criterion and the square factor `d^2` identify its sign with the
   quadratic character of `a*d`.
4. If `a != 0`, use the exact decomposition
   `M = L(c/a) * D(a,det(M)/a) * U(b/a)`. If `a=0`, left multiplication
   by `S=[[0,-1],[1,0]]=U(-1)*L(1)*U(-1)` makes the matrix upper
   triangular with nonzero diagonal. The matrix `S` has determinant and
   sign one.
   These branches cover every invertible matrix, including scalar and
   repeated-eigenvalue matrices. Apply the already proved composition
   and sign laws; do not assume diagonalizability.

An independent [finite arithmetic check](../outputs/research/mathematics/projective-parity-finite-cases.json)
passes **all 41,952 invertible matrices** over primes 3, 5, 7, 11 and 13,
including the Gaussian decomposition and all four characteristic cases.
The checker uses the source's negative projective-coordinate convention.
At `ell=3`, the unipotent `[[1,1],[0,1]]` has cycle lengths `[1,3]`;
omitting its fixed point gives the wrong sign. These checks validate the
proposed statement and conventions; the general Lean theorem and the
polynomial-fiber transfer are still unproved. R1.1 remains pending.

## Other required mappings

| Paper | Matrix scope | Boundaries retained |
| --- | --- | --- |
| P28 | Both division recurrences and memoization, torsion/Frobenius, exceptional recursive components, actual prime selector, CRT/Hasse, complete original count and prices. | Prime smooth input, admission and sampler shape; separate square-root application excluded. Degree-14 source majorant is not the paper's tighter exponent. |
| P29 | Hasse/classical foundation, projective action and signs, actual Atkin scan, kernel-series recovery, generated-root signed retry, complete matching/refinement and zero mathematical failure. | P29-R1 remains required. Special fibers and unsupported denominators defer to exact computation. |
| P30 | Analytic norm with all multiplicities, actual complex kernels, localized integral specialization, genuine cyclic quotient, regular signed targets, accepted finite-field fibers and full-entry costs. | `Z[1/(ell+1)!]`, characteristic and inverse guards; actual recurrence and complete recomputation costs. No useful-prime supply or tighter source exponent inferred. |
| P30a | Least source exponent, both congruences, finite multiplier character, full Gamma0 invariance, trace/cusp consequence and complete finite generator. | Source-specific equivalent proof; no claim to formalize every eta quotient or the unused general multiplier formula. |

The [primary comparison](../outputs/research/mathematics/sea-faster-claims.json)
separates tighter literature claims from proved implementation bounds.
An original 1971 Velu full-text audit is not claimed: its formulas are
supported here by P29/P30 and the checked actual-quotient algebra.

The native observation adapter from the preceding sign repair remains in
[its separate handoff](GROUP_SIGN_PARITY_WORK.md#separate-nativeoracle-handoff).
It is not part of this purely mathematical paper audit.
