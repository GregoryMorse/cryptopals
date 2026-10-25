# Integer characters, cubic coordinates and complete scans

Checkpoint: 2026-10-25. **M16** extracts the remaining integer
quadratic-character/lift mathematics from mixed parent rows 20–21 and 35.
Its **39 exact endpoints** compile without diagnostics on Lean
4.35.0-rc3 at `-M 2048`. The combined audit passes **4,235 exact endpoints** over **1,861 local
modules**, with **1,868 current pinned inputs**. Only `propext`,
`Quot.sound` and `Classical.choice` occur. Every new target and exact
query uses `-M 2048`; retained dependency caps are unchanged. See
[the exact M16 receipt](benchmarks/integer-curve-coordinate-proofs.json)
and [the combined receipt](benchmarks/mathematics-first-proofs.json).

## Exact proof map

| Module | Endpoints | Result |
| --- | ---: | --- |
| `IntegerQuadraticCharacter` | 15 | The actual handwritten modular-power accumulator computes Euler's criterion. The integer result is exactly 0, 1 or `p-1`; decoding gives the field character 0, 1 or -1. Every checked return branch is exact and the defensive error branch is unreachable on odd primes. Signed reduction, periodicity, zero and square existence are connected. |
| `IntegerCurveCoordinates` | 24 | The computed normalized cubic includes both short-Weierstrass and Montgomery equations. Raw and pre-normalized evaluation agree. The integer character predicate accepts exactly the coordinates with a field square root. The existing complete manual canonical-root program supplies exact point lifts, and the bounded scan returns the first valid canonical point, exact next cursor and count. Exhaustion is equivalent to rejection of every field coordinate. |

The common polynomial is

```text
x*x*x + a2*x*x + a1*x + a0.
```

Use `(a2,a1,a0)=(0,a,b)` for short-Weierstrass and `(A,1,0)` for
Montgomery. Coefficients and input coordinates may be arbitrary signed
integers. No smoothness or group-order premise is needed for this
coordinate-equation result; group laws have their own explicit domains.

## Branches, roots and finite work

Primality and `p>2` are explicit theorem premises. Euler's criterion is
reused from Mathlib. Its exponentiation is connected to the actual
manual square-and-multiply program proved in
[M14](PROJECTIVE_INTEGER_LADDER.md); the decoder does not assume the
observed power happens to belong to the three allowed bins.

Zero is accepted as a square. In particular, every Montgomery cubic has
the canonical lift `(0,0)`. Thus its full coordinate scan succeeds from
every natural starting cursor, without any sampling hypothesis. This
does not claim that a scan with additional nonzero or order filters
succeeds; those filters need their existing witness or other proof.

Canonical root lifting reuses `CanonicalRootSource.root` and its proved
Tonelli–Shanks totality and minimum-root specification. The returned
coordinates satisfy `x<p`, `y<p`, `y<=p-y` and the cubic equation. Absence
is equivalent to the character predicate rejecting. The connection is
mathematical composition of the existing root program, not a new proof
of the entire Python/C# Tonelli execution or a compiler theorem.

The source-shaped scan stores the next *unreduced* cursor, examines each
coordinate modulo `p`, and stops at its first lift. Its count is at most
its fuel. On success, all earlier coordinates reject and
`count=next-start`. With fuel `p`, it exhausts exactly when every
canonical coordinate rejects, and exhaustion costs exactly `p` tests.
This counts predicate/root calls, not their internal arithmetic work or
native elapsed time. The underlying finite traversal is reused from M11.

## Python and C# arithmetic routes

Both languages retain their native-power reference routes and expose
manual variants of coordinate membership and canonical point lifting.
Python uses the `manual=True` keyword. C# preserves the existing one-argument
`PointFromX` and published `IsCurveCoordinate` entry points, adding
`PointFromXManual` and `IsCurveCoordinateManual`. The parameterized
Montgomery helper also exposes its cubic and both predicate routes.

The character API now states its odd-prime domain through an explicit
odd-modulus guard in both reference and manual routes. This guard is
not a primality test: odd primality remains a precondition. Square-root
APIs retain characteristic-two support. C#'s reference root routine was
missing that special case; it now agrees with the manual routine for
both field elements. Invalid moduli below two are rejected explicitly.

Run `python scripts/check_curve_coordinate_routes.py`. Its
[pinned arithmetic receipt](benchmarks/curve-coordinate-host-routes.json)
passes **941 field-value cases** and **2,763 cubic-coordinate cases**.
It independently enumerates every root on the fields of orders
2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 41 and 97. Both square and
nonsquare cases, zero, signed/oversized inputs and canonical minimum
roots are covered. Additional published-field squares supply independent
known roots. Python's manual paths run with native `pow` disabled.
Both C# routes and preserved entry points pass a warning-free build.

The existing projective and Jacobian group/batch checks also pass after
the arithmetic API additions. These finite tests supplement the general
Lean results; their case count is not a probabilistic success theorem.

## Scope and remaining boundary

This is deterministic mathematics; no random failure event is needed on
its stated domain. It closes the character/coordinate/root/scan bridge.
It does not identify a group infinity with every zero x-coordinate, or
claim exact order from a zero x-only result alone. Those statements need
the appropriate existing group/order hypotheses.

The subsequent [A1 round](FILTERED_COORDINATE_SCANS.md) now proves the
complete integer filter and exact published first-match returns/counts.
Parent rows remain open for native adapters, protocol composition and
execution/resource evidence. The subsequent [A2 map](CANONICAL_RESIDUE_COMPLETION.md)
also closes two-sign arithmetic completion.
The historical noncanonical raw-word point-formula propagation is a
separate remaining arithmetic-model gap; the standard canonical group
formulas in M13/M15 do not prove it. Historical runtime/observation and
adaptive recovery work remain separately delegated. The external
CryptoQUBO source is unchanged.
