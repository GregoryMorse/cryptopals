# LLL basis quality and successive minima

This continues [the polynomial-work checkpoint](LLL_POLYNOMIAL_WORK.md).
Thirteen source/audit pairs add **101** exact endpoints. Every mathematical
body compiles on Lean 4.35.0-rc3 with `-M 2048` and zero diagnostics.
The combined gate passes **1,029 exact endpoints**, Lake freshness across
**433 local dependency modules**, and all **440 pinned input hashes**.
Only `propext`, `Quot.sound` and `Classical.choice` occur. Focused targets
and the combined query use 2 GiB; retained dependency caps are unchanged.
Source checkpoints: `f8d6e74` and `b4e6a14`. See the
[completed receipt](benchmarks/mathematics-first-proofs.json).

**M06.2's quantitative basis-quality mathematics is closed.**
It covers the actual computed reducer on independent rectangular integer
input at the source parameter `delta=99/100`. No successful output, branch
trace, supplied shortest vector, or precomputed orthogonal table is an
input to the unconditional quality endpoints. The exact published branch
certificate and a justified extraction domain remain open.

| Module | Endpoints | Result |
|---|---:|---|
| `LllQualityNorms62` | 9 | The adjacent ratio, its powers, and the finite geometric factor. |
| `LllQualityRows62` | 7 | Every reduced row's squared length in terms of its own or a later Gram–Schmidt squared norm. |
| `LllIntegerCoordinates62` | 9 | Integer lattice coordinates, their largest nonzero index, and the corresponding orthogonal lower bound. |
| `LllVectorQuality62` | 6 | First-vector approximation against every nonzero lattice vector; nonzero rows and lattice membership. Includes the stronger gap audited below. |
| `LllDeterminantQuality62` | 8 | Prefix and full product/Hermite bounds with the exact triangular exponent. |
| `LllIndependentCompetitors62` | 5 | The dimension argument and all-row quality against independent competitors. |
| `LllSuccessiveMinima62` | 12 | Actual attained squared successive minima, monotonicity, positivity, lattice invariance, and reduced-row bounds. |
| `LllPrimitiveExposure62` | 8 | Relative primitivity, a meaningful direction gap, both possible signs, and a sufficient finite orthogonal certificate. |
| `LllExposureGapAudit62` | 5 | A negative control: the stronger all-vector gap is impossible in dimensions at least six. |
| `LllVolumePreservation62` | 7 | Full Gram determinant preservation through descending reductions, swaps, iterations and complete execution. |
| `LllCompleteQuality62` | 9 | Quality of actual computed output against the original input lattice, minima and determinant, together with complete program work. |
| `LllEuclideanMinima62` | 8 | Rational/real independence equivalence and minimum characterization over every nonnegative real squared radius; real-valued output bounds. |
| `ConcreteLll62Quality` | 8 | Published rank-22 instances, including the combined quality/work endpoint and conditional direction exposure. |

## Ratios, integer coordinates and arbitrary vectors

The custom `norm` throughout the rational modules is a **squared**
Euclidean norm. Write `s_i` for the squared norm of orthogonal row `i`.
Size reduction and the Lovasz inequality give

```
rho = delta - 1/4 = 37/50,
alpha = 1/rho = 50/37,
rho*s_i <= s_(i+1),
s_i <= alpha^(j-i)*s_j       (i <= j).
```

The row expansion, orthogonality and coefficient bounds imply

```
normSquared(b_i) <= alpha^i*s_i,
normSquared(b_i) <= alpha^j*s_j       (i <= j).
```

An arbitrary integer lattice member is represented by integer coordinates
in the basis. For a nonzero member, its largest nonzero coordinate has
absolute value at least one. Taking the dot product with the corresponding
orthogonal row and bounding a residual sum of squares gives
`s_top <= normSquared(v)`. No assertion of uniform or random coordinates
appears. Thus for every nonzero integer lattice vector,

```
normSquared(b_0) <= alpha^(m-1)*normSquared(v).
```

## Genuine successive minima, including real radii

For row `k`, a family of `k+1` independent competitors cannot all have
integer basis coordinates supported in the first `k` positions. The proof
uses a linear map from that coordinate prefix and its finite dimension.
Combining its nonzero tail with the previous inequalities bounds row `k`
against any common squared-radius bound for that family.

The mathematical `minimum` is the least natural squared radius admitting
the requested number of independent integer lattice vectors. Independent
basis prefixes establish existence. Well-ordering supplies an attained
minimum; it is monotone, zero at count zero, positive at positive count,
and invariant under equality of integer lattices. This noncomputable
mathematical definition supplies no oracle to the reduction algorithm.

For integer-coordinate vectors, rational and real linear independence are
equivalent. The forward proof uses a positive integer Gram determinant
cast to the reals; the reverse proof casts finite relations. Integer
squared lengths allow the real radius to be replaced by its natural floor.
Consequently the same minimum is attained and least among **all
nonnegative real squared radii**, not only rational or integer radii.
`realSquared` is explicitly the sum of coordinate squares; the proof does
not use the default norm on a function space.

Writing `lambda_(i+1)^2` for that minimum, the actual computed output obeys

```
normSquared(output_i) <= alpha^(m-1)*lambda_(i+1)^2.
```

The minimum refers to the **original input lattice**. Both rational and
real-valued versions are proved. In ordinary Euclidean length this is the
usual square-root approximation factor `alpha^((m-1)/2)`.

## Volume, products and the original determinant

For every prefix, the product of its Gram–Schmidt squared norms is the
integer Gram determinant. Finite sums give the exact triangular exponent:

```
product_(i<k) normSquared(b_i)
  <= alpha^(k*(k-1)/2)*det(Gram(prefix_k)),
normSquared(b_0)^k
  <= alpha^(k*(k-1)/2)*det(Gram(prefix_k)).
```

These include empty prefixes and rectangular full-rank input. Full Gram
determinant preservation is proved for descending size reduction, adjacent
swaps, the outer step and complete execution. The computed-output versions
therefore use the **input** Gram determinant. That determinant is squared
covolume; no ambient square-matrix restriction is introduced.

The source's output quality and its earlier bit-work theorem are composed
in one endpoint. For the published `22` by `22` matrix, the first-vector
and successive-minimum factor is `alpha^21`; the product/Hermite factor is
`alpha^231`. Volume preservation and the complete work bound `C*178^11`
are instantiated with `C=847515827363384485`.

## Premise audit and the two signs

This checkpoint found a mathematical defect in the stronger, previously
proposed `ExposureGap`: it asks every vector except `0,v,-v` to have
squared length strictly greater than `alpha^(m-1)*normSquared(v)`. The
vector `2v` has squared length exactly `4*normSquared(v)`. Lean proves
`alpha^(m-1)>=4` for `m>=6`, so that stronger premise is impossible in
these dimensions, including the published rank-22 lattice. Its conditional
theorem is retained as a negative control; it is not the useful exposure
assumption. This is a correction to our proof premise, not a claimed
erratum in a research paper.

`DirectionGap` instead separates every lattice vector outside **all integer
multiples** of the target. Every independent basis row is primitive
relative to its own integer lattice: if it is an integer multiple of
another lattice member, the multiplier is `1` or `-1`. The first-vector
bound and this primitivity prove that the reduced first row equals one
of the two signs under the explicit direction gap.

A valid reference basis with target as its first row and sufficiently
large remaining orthogonal squared norms gives a finite sufficient
certificate for that gap. **No theorem here asserts that the actual
challenge data satisfies the certificate or gap.** Nor is the sign resolved
by this geometric result alone. The subsequent
[decision-trace checkpoint](LLL_DECISION_TRACE.md) proves a stronger fixed-
input obstruction: this specified witness does **not** satisfy the
meaningful direction gap either. A shorter vector in its original lattice
lies outside all its integer multiples. The conditional theorem remains
useful on inputs meeting its premise; it cannot certify this fixed target.

The existing certified fixed replay places its specified witness in
**row 1**, as recorded by `ConcreteLll62Result.receipt_witness_row`.
The exact-execution gate must preserve that row/extractor correspondence;
it must not substitute a claim that this witness is the first vector.

## Remaining mathematical gates

M06.1's stated elementary bit-work model and M06.2's basis-quality
mathematics are complete; M06.3a's certified integer row receipt was
already complete. M06.3b.1's complete decision checker, generated source
trace and exact sparse/array/receipt composition are now proved; see
[the decision scope](LLL_DECISION_TRACE.md). M06.3b.2 must still kernel-
check the full published numerical schedule. The extraction domain also needs a justified certificate or an
accurately restricted statement; an explicit conditional theorem alone
does not establish success on arbitrary data.

M06 and mixed parent rows 25–26 remain open. M07 follows these gates in
the ordered [mathematics queue](MATHEMATICAL_GAPS.md). Protocol behavior,
cryptographic distributions, operational failure accounting and the
repository-wide release audit remain separately delegated.
