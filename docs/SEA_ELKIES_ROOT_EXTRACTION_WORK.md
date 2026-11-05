# Complete Elkies root extraction

Source checkpoint: **2026-11-05**, Lean **4.35.0-rc3**. Subgate
**A6d.2e.3e.2d is source-closed in 90 endpoints across ten modules**.
Every source has zero diagnostics. Exact-name inspection allows only
`propext`, `Quot.sound` and `Classical.choice`. The
[self-contained receipt](benchmarks/sea-elkies-root-extraction-source-checkpoint.json)
retains source/prerequisite/control hashes, compiler evidence, exact
theorem names and axiom sets, temporary-query hashes and any measured
memory exceptions. Aggregate queries were removed after hash/name/axiom
verification; individual audit sources remain. Combined Lake publication
is pending.

Source caps: 73 source endpoints at 2048 MiB; 17 source endpoints at 3072 MiB. Axiom inspections: 32 exact-name queries at 2048 MiB; 31 exact-name queries at 2048 MiB; 27 exact-name queries at 3072 MiB.
Successful caps are recorded below; prior dependency caps are unchanged.

| Source module | Endpoints | Successful source cap, MiB |
| --- | --- | --- |
| `SEAElkiesRootPairWork` | 10 | 2048 |
| `SEAElkiesRootDiscriminantWork` | 4 | 2048 |
| `SEAElkiesRootCandidateWork` | 10 | 2048 |
| `SEAElkiesQuadraticRootWork` | 8 | 2048 |
| `SEAElkiesQuadraticRootMeaning` | 11 | 2048 |
| `SEAElkiesRootExtractionWork` | 11 | 2048 |
| `SEAElkiesRootExtractionMeaning` | 9 | 2048 |
| `SEAElkiesRootPrefixWork` | 7 | 3072 |
| `SEAElkiesRootPrefixMeaning` | 10 | 2048 |
| `SEAElkiesRootPrefixGeometry` | 10 | 3072 |

## Literal arithmetic and complete costs

The linear branch computes the signed negation of the constant, performs
the host's field normalization and copies its singleton output. The
quadratic branch forms **raw** `b*b-4*c` and passes it to the already
proved manual square-root routine with nonresidue-test budget exactly `p.size`.
The discriminant's original-input bit bound covers both products and
the unreduced subtraction. No premature modular reduction is inserted.

The negative candidate is evaluated before the positive candidate.
Each forms raw `-b+sign*r`, executes its **own** manual inverse of two,
forms the unreduced product and then normalizes. The complete cost pays
both inverse calls even if their results are equal, or the discriminant
root is zero. Failed inverse prefixes are priced too; prime p>2 proves
that rejection cannot occur on the reached parent branch.

A manual two-entry routine returns the unique strictly increasing list
whose membership is exactly equality to either candidate. It covers the
duplicate singleton and both integer orders. That is the mathematical
contract of Python's sorted set and C#'s distinct ordered array; the
proof route does not depend on either host's sorting implementation.
Conservative integer prices cover comparisons, set-key work and copying;
this is algorithmic mathematical verification, not an AST, allocator or
library implementation proof.

Array-length controls and every unsupported-degree branch are paid.
Nonsquare rejection and bounded square-root exhaustion execute no inverse
and retain their full discriminant/search work. A returned quadratic has
exactly two separately executed inverse calls. Whole-prefix costs start
with original signed curve coefficients, prime p, arbitrary ell,
coefficient mode, verification count and Newton order. The preceding
executed producer derives width, bit sizes and literal monic shapes;
no successful search transcript, supplied root or local cost callback is
a cost premise.

## Exact roots, signs and failure classification

A successful square-root computation derives its discriminant equation
and canonical range. Both signs yield exactly the quadratic equation's
field roots, and ordering/deduplication preserve the full set. Returned
lists are canonical, strictly increasing, nonempty and have at most two
entries. Canonical integer representatives also make their field casts
duplicate-free. The complete prefix proves that the list contains
**exactly all prime-field roots of the universal eta fiber at the original
curve j**, and its length equals the fixed polynomial's degree. Literal
returned arrays agree across both hosts, coefficient modes and Newton
orders at a shared verification count.

The actual quadratic filter is already split and squarefree. Splitting
supplies a root, which derives that its discriminant is a square. Its
two distinct field roots rule out zero discriminant. Thus nonsquare
rejection is unreachable on that actual branch, and a completed quadratic
returns exactly **two distinct field roots**. The 3 mod 4 shortcut
completes unconditionally on this branch. In the slow case, extraction
defers **iff** no nonresidue occurs among the candidates
`2 <= candidate < 2+p.size`, also below p. This proves the exact bounded
failure event; it does not assert a universal logarithmic nonresidue
existence theorem. The later deterministic Schoof fallback must absorb
that event. No whole-challenge probability bound is claimed here.

## Next mathematical exit

**3e.3:** compose each actual regular proposal, kernel construction,
separate Vélu tuple comparison, checked eigenvalue and final inverse/trace.
Price rejected/discarded candidates and derive the actual returned trace.
Then **3e.4** must compose the complete root loop and all exceptions and
deferrals. Complete parent Elkies, Atkin, SEA controller/fallback,
auxiliary-prime bounds and asymptotics remain open: five coarse gates.
Native capacity domains remain separate. Protocol/recovery sources are
unchanged.
