# Complete integer coordinate filters and exact finite scans

Checkpoint: 2026-10-26. This is the pure-mathematics **A1** round from
[the ordered arithmetic queue](MATHEMATICAL_GAPS.md). It adds **47 exact
endpoints** in two modules, compiled without diagnostics on Lean
4.35.0-rc3 at `-M 2048`. The combined audit passes **5,488 exact endpoints** over **2,170 local
modules**, with **2,177 current pinned inputs**. Only `propext`,
`Quot.sound` and `Classical.choice` occur. Every new target and exact
query uses `-M 2048`; retained dependency caps are unchanged. See
[the exact A1 receipt](benchmarks/filtered-coordinate-proofs.json) and
[the combined receipt](benchmarks/mathematics-first-proofs.json).

## Exact proof map

| Module | Endpoints | Mathematical result |
| --- | ---: | --- |
| `IntegerCoordinateFilter` | 24 | The complete reduced integer Boolean filter equals the existing field predicate. All return/reject branches, canonical and nonzero returned projections, every divisor test, first success, next cursor, exhaustion and bounded scalar-call guards are covered. A known witness bounds actual scan work by its offset plus one. |
| `ConcreteIntegerCoordinateFilter` | 23 | Existing published seed certificates transport through that integer computation. All starting cursors terminate. The seven default prime scans each take exactly five coordinate tests and return their certified numeric projections. The combined default scan takes exactly one test and returns its certified projection. Four explicit field-square certificates establish the earlier rejections, and all scalar calls fit the fixed width. |

The generic parameters are the prime modulus, coefficient, total
multiple, requested period, bit width and list of divisor tests. The
proof route uses the actual manual integer power and projective fold
from M14, and the integer character/cubic classifier from M16. It does
not replace these programs with opaque field exponentiation.

## Complete predicate and returned value

For a canonical input `u`, the computed Boolean requires:

1. `u != 0` and the base-curve cubic has no root.
2. `v = ladder(u, total / order)` is nonzero.
3. `ladder(v, order) == 0`.
4. `ladder(v, order / q) != 0` for every listed `q`.

Lean proves that entire Boolean equals `fieldAccepts`. The concrete
`fieldAccepts` definition is exactly the already-proved published
`ConcreteChallenge60HostPredicate.accepted`. `probe` returns the actual
integer projection only when this Boolean accepts. It rejects exactly
when the Boolean rejects, and every returned projection is bounded by
the modulus and nonzero.

This equality is an arithmetic theorem. It does not assert that a zero
x-only result universally denotes group infinity or establishes exact
order. The published numeric outputs are the same projections already
covered by the existing geometric seed/order certificates; the new
first-match proofs identify precisely those returned values.

## Exact source scan and practical work

The counted scan visits `(start+offset) % p`, returns its first accepted
projection and the next unreduced cursor, and costs at most its fuel.
Its exhaustion count equals its fuel. With fuel `p`, exhaustion occurs
exactly when every canonical field input rejects. Any accepted witness
therefore proves termination from every natural start.

The stronger witness theorem bounds the actual first-success count by
`offsetFor(p,start,witness)+1`. For the published prime cases, start 2
and witness 6 give at most five tests. Explicit roots certify that
coordinates 2, 3, 4 and 5 all belong to the base curve and must reject.
Consequently each such scan takes **exactly five tests**, returns the
seed-six projection and advances its cursor to **7**. This is a proof of
the computed first-match output, not just existence of a later witness.

The combined start and witness are both 1000, so it takes **exactly one
test**, advances its cursor to **1001**, and returns
`215088489666258238760691880172832029182`.

Scalar-domain proofs establish width 128, the total and requested periods
below `2^128`, and the same bound for every quotient. Generic checked
projection, period and divisor theorems discharge the actual signed
fixed-width ladder guard before those arithmetic calls. The scan count
counts coordinate probes; it is not an elementary bit-work or physical
time claim. M14 supplies the component loop counts.

## Python/C# evidence

Run `python scripts/check_filtered_coordinate_routes.py`. The
[pinned receipt](benchmarks/filtered-coordinate-host-routes.json) checks
all eight actual source selectors against the Lean-certified projections.
No exchange, tag, recovery or protocol function runs.

Python instruments the actual source selector twice: its native-power
route and its manual arithmetic route with native `pow` disabled. Its
cache is cleared before each route. C# checks the actual source selector's
returned value and separately counts both native/manual arithmetic
filter replays. Across the two routes per language, the eight configured
scans take **72 coordinate tests** and **60 ladder calls**: each prime
case takes five probes and three ladder calls; the combined case takes
one probe and nine ladder calls. Both languages reject zero, one and
nondivisor orders in the focused check. The C# build has no warnings or
errors.

These native checks are algorithmic parity evidence, not formal compiler
or cache/runtime proofs. Complete factor-prefix validation and the host
adapter remain separately scoped. No source selector implementation or
protocol behavior changed in this round.

## Remaining mathematics

**A2 is now closed separately:** complete canonical point signs, manual
signed CRT and bounded arithmetic completion; see
[the exact map](CANONICAL_RESIDUE_COMPLETION.md). A3a–c cover the literal
historical word/point/window programs. Those are distinct from the
canonical field/group formulas proved here and in M13/M15. The mixed
parent challenge rows and the repository-wide generated audit remain
open; this focused deterministic result adds no probability hypothesis.
