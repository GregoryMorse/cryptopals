# Division-polynomial memo schedules and cached-value bounds

**85 exact endpoints in eight modules** establish the deterministic memo
scheduling and cached-value component of A6d.1c. Every module compiled
without diagnostics with Lean 4.35.0-rc3 at **2,048 MiB**. The combined audit
passes **5,763 exact endpoints** over **2,233 local modules**, with all
**2,240 main source pins** current and standard axioms only. The
[proof receipt](benchmarks/schoof-memo-schedule-work-proofs.json) records the
combined axiom audit; the [native receipt](benchmarks/schoof-memo-schedule-work-checks.json)
records independent manual caches and the original Python/C# routes.

This closes **A6d.1c.1: scheduling, lookup-reference work and cached outputs**.
[A6d.1c.2a subsequently closes 94 endpoints](SCHOOF_DIVISION_NODE_WORK.md)
for base expressions, all recurrence temporary operands and complete local
polynomial arithmetic. **A6d.1c is now closed** by
[85 further weighted memo/public-entry endpoints](SCHOOF_WEIGHTED_DIVISION_WORK.md). A cached
output's degree bound alone does not bound every intermediate by that same
degree. Complete Schoof/SEA bit complexity is not claimed.

| Module | Endpoints | Result |
| --- | ---: | --- |
| [SchoofRecurrenceSchedule](../lean/SchoofRecurrenceSchedule.lean) | 12 | Literal tagged/free child order, repeated even reads, strict descent, positivity and the halving window. |
| [SchoofRecurrenceCover](../lean/SchoofRecurrenceCover.lean) | 13 | Dependency-closed cover of at most nine indices per binary level; all reached indices and distinct-key bounds. |
| [SchoofMemoScheduleWork](../lean/SchoofMemoScheduleWork.lean) | 12 | Postorder insertion, fresh misses, exact cache growth, hit/miss decomposition and logarithmic reads, for arbitrary retained initial keys. |
| [SchoofMemoScheduleMeaning](../lean/SchoofMemoScheduleMeaning.lean) | 7 | Exact cache-key projection from the manual value evaluator, preserving successful values and validity; tagged source specialization. |
| [SchoofMemoLookupWork](../lean/SchoofMemoLookupWork.lean) | 10 | Manual list lookup correctness, comparisons/probes, complete comparison-work envelopes, insertion accounting and Python free-route extra hit retrievals. |
| [SchoofDivisionFreeMemo](../lean/SchoofDivisionFreeMemo.lean) | 11 | Literal cached free evaluator, eager five-entry seeds, correct repeated reads, one shared prepared fourth-power value, unconditional successful evaluation and classical meaning. |
| [SchoofDivisionMemoBounds](../lean/SchoofDivisionMemoBounds.lean) | 12 | Derived canonical coefficients and quadratic upper degree/length for both memoized recurrences, including characteristic-divisible indices. |
| [SchoofMemoSessionWork](../lean/SchoofMemoSessionWork.lean) | 8 | Retained tagged sessions over any supplied index list, cumulative cache/miss/read/reference-work bounds and exact value-evaluator projection. |

## The logarithmic bound

For a center `q`, define its band as the natural-number interval

```text
[max(0, q - 4), q + 4].
```

The cover is that band, followed recursively by the cover of `floor(q/2)`
while `q > 4`. Each band has at most nine elements. Every child of an
expanded index `k` lies between `floor(k/2)-2` and `floor(k/2)+2`.
Halving a band therefore sends its children into the next band. At the
bottom, the current band already contains every possible child. This
proves closure, including natural-number subtraction at the lower edge.

For `K = bit_length(n) + 1`, the theorem derives:

```text
distinct new keys = cache misses = cache insertions <= 9K
logical cache reads <= 7 * misses + 1 <= 63K + 1
final cache size <= initial cache size + 9K.
```

The bound concerns the memoized computation, not the exponentially larger
unmemoized recursion tree. It does not assume that earlier C# cache entries
belong to this root's cover: hits on those entries return before expanding
their children. All actually inserted indices are at most the requested
root. The cover can contain additional unused indices.

Each source child list is kept literally. Both odd recurrences read
`[m+2, m, m-1, m+1]`. Their even recurrences differ:

```text
tagged:        [m+2, m-1, m-1, m-2, m+1, m+1, m]
division-free: [m-1, m-1, m+2, m-2, m+1, m+1, m]
```

These are sequences, not sets. Removing repetitions would undercount hits;
reordering them would change the cache trace.

## Value correctness and degrees

The value-independent scheduler is connected to the manual polynomial
evaluator by induction over its actual child sequence and cache state.
The mathematical specification appears only in proofs; the executable
evaluator computes its values from the base formulas and recurrences.

The division-free evaluator uses its own literal even sequence, rather
than silently inheriting the older abstract evaluator's unique-child
order. Its seed values 0 through 4 are all constructed eagerly, including
for public root 1. The prepared `(4f)^2` value is passed into the
recurrence. These facts matter for the remaining one-time arithmetic cost.

Canonical source arrays have length at most `n^2+1`, and every coefficient
lies in `[0,p)`. With `p < 2^H`, every coefficient therefore has absolute
bit length at most `H`. This uses the general upper degree theorem for
division polynomials, not an exact-degree theorem that assumes the index
is nonzero in the field. Zero polynomials, singular curve coefficients
and indices divisible by the characteristic remain covered.

For all computed child indices, `index <= root` gives the uniform output
width `root^2+1`. Eager division-free seeds can exceed a small root, so a
whole-entry bound must use at least `max(root,4)`. Raw base expressions
and temporary products still require their separate bounds.

## Explicit cache-work route

The efficient native caches stay in place. An executable independent
reference uses a list scan and prepend insertion; Lean proves its found
value predicate, probe count and a bit-work bound. For keys and query of
at most `B` bits, one comparison/loop unit is bounded by

```text
P(B) = (2B+1)^2 + 2
lookup cost <= cache_length * P(B) + 1.
```

The source-shaped scheduler charges every read at its current cache size
and charges each insertion by an explicit parameter `I`. Its proved
single-root reference-work envelope is

```text
(63K+1) * ((initial_size+9K)*P(B)+1) + 9K*I.
```

The supplied `B` bounds retained old keys too; it cannot be inferred from
a smaller current root. This is an elementary arithmetic reference-work
model, not a wall-time, allocation or dictionary-internals claim.
Python's division-free source tests membership and then retrieves the value
on a hit. Its total lookup/retrieval accesses are exactly
`2*logical_reads-misses`, hence at most `126K+2`. The one-read work
envelope above is not mislabeled as that two-access source's complete cost.

For a retained C# tagged session with requested roots `n_i`, set

```text
W = sum_i (bit_length(n_i)+1), r = number of requested roots.
```

Then total misses are at most `9W`, total reads at most `63W+r`, final
cache size at most `initial_size+9W`, and reference cache work at most

```text
(63W+r) * ((initial_size+9W)*P(B)+1) + 9W*I.
```

Repeated roots and discarded earlier work are retained. This theorem accepts
the actual supplied root list; bounding how the controller selects that list
belongs to A6e.

## Native checks and the remaining exit

The reproducible checker is:

```text
python scripts/check_schoof_memo_schedule_work.py
```

It compares original and instrumented C# bodies, original Python functions,
an AST-derived Python route with manual caches, and an independent scheduler.
It uses an offline C# project with package sources disabled. Both manual
polynomial algorithms compute their arrays, rather than accepting cached
answers from a table.

The passing matrix has **198 C# calls and 198 Python calls**, nine retained
C# sessions, **81 retained-root hits**, **9,117 logical cache reads**,
**2,052 insertions**, **2,259 extra Python free-route hit accesses**,
**1,863 cached-value degree/height checks** and **38,043 manual lookup probes**.
A further **1,040 independent scheduler cases** include roots up to
**4,096 bits**. Native polynomial calls use roots up to 31. Scheduler-only
large-index cases do not claim to construct astronomically large polynomials.

The original A6d.1c.2 inventory below is retained as a proof checklist.
Its local arithmetic is now closed; see the subsequent closure below.

1. Bound every raw base expression from normalized a/b, including the
   ordinary integer cube, weighted products and signed sums; charge eager
   free-route setup even at roots 1 and 3.
2. Bound all temporary arrays and signed coefficient heights in both literal
   recurrences; compose the proved normalized Karatsuba, difference and
   division primitives. Do not infer temporary bounds solely from the
   normalized returned polynomial.
3. Charge Python's single entry inverse of two, C#'s per-even inverse of
   two, each exact cubic division and C#'s recomputed F property.
4. Compose these arithmetic costs with the proved miss/hit/session
   schedules, including Python's extra free-route hit retrieval. Preserve
   rejection guards and the existing valid prime-field public domain.

After that, continue in order with A6d.2 full curve-counter/controller cost
composition and A6e actual auxiliary-prime search and degree bounds. No
protocol implementation or cryptographic distribution assumption is part
of this component.


## Subsequent local-arithmetic closure

[A6d.1c.2a now closes 94 endpoints](SCHOOF_DIVISION_NODE_WORK.md) for every
raw base prefix, eager free setup, derived recurrence temporary operands,
normalized primitive costs and the complete checked tagged even finish.
The stronger derived width is 4W+12. A6d.1c.2b subsequently closes weighted
memo arithmetic and full public-entry/control/setup composition; see
[the final proof map](SCHOOF_WEIGHTED_DIVISION_WORK.md).

## Original source inventory (superseded by the local-arithmetic closure)

The following source counts guide the next proofs. They are an implementation
inventory, not an audited arithmetic-cost closure.

| Miss case | Tagged product calls | Additional work |
| --- | ---: | --- |
| Odd recurrence | 6 | Each tagged product always multiplies once and may multiply by f again; two cubes retain both of their products. Negation, addition, parity/guard work and Python/C# normalization must be charged. |
| Even recurrence | 5 | Each product may multiply by f again. The final quotient scaling adds one ordinary polynomial product. Exact cubic division includes the computed inverse of its leading coefficient. |
| Division-free odd recurrence | 0 | Seven ordinary polynomial products: three on each side, then one chosen-side multiplication by the prepared fourth-power factor. |
| Division-free even recurrence | 0 | Five ordinary polynomial products, including the final middle-times-difference product. |

For the tagged route, C# normalizes F at every actual property read;
Python retains its normalized f. C# computes inverse(2,p) after every even
division; Python computes it once before any memo read, even at public
root 1. Division-free setup always builds both prepared-factor products
and base entries 3 and 4 before its first memo read.

A useful candidate for the next local proof is a temporary width envelope
of `16*(max(root,4)^2+1)+64`. This deliberately has slack for repeated
tagged multiplication by the cubic and the prepared factor's seven cells.
It must be derived by following every source product, not adopted as a
premise. The bound on cached outputs already proved above supplies each
child input. Existing Karatsuba prefix theorems then bound raw signed
multiplication operands; they do not require rebuilding their proofs.

Likewise, normalization of a/b derives their field-height bound before
forming the raw base coefficients. Ordinary a cubed, weighted products,
signed sums and each normalization require their own elementary work
charges. The initial signed a/b inputs need a separate input-height
parameter for the two reductions. A current root's bit length cannot
bound retained earlier cache keys or their comparison work.
