# Configured bounded group tables and coordinate lifting

Checkpoint: 2026-10-26. This is the pure mathematical endpoint M11 in
[the ordered queue](MATHEMATICAL_GAPS.md), part of mixed parent row 35.
There are **122 new exact endpoints** in thirteen modules. Every source
compiles without diagnostics under Lean 4.35.0-rc3 with `-M 2048`.
The combined freshness and exact-name axiom audit passes **5,212 endpoints**
across **2093 local modules**; all **2100 pinned input hashes** match.
Only `propext`, `Quot.sound` and `Classical.choice` occur. Every new
source/audit target and its relevant query family use `-M 2048`; retained
dependency caps are unchanged.

See [the exact gate receipt](benchmarks/bounded-group-table-proofs.json) and
[the combined receipt](benchmarks/mathematics-first-proofs.json).

The mathematical programs follow the arithmetic and index recurrences in
`Python/Set8/ec_bounded_log.py` and `CSharp/Set8/EcBoundedLog.cs`.
This is algorithmic mathematical verification, with explicit representation
and domain assumptions. Native compiler, array API and curve-arithmetic
execution refinement remain separate.

## Exact obligations discharged

| Module | Endpoints | Mathematical result |
| --- | ---: | --- |
| `BoundedTableWalk` | 10 | The actual repeated-point baby loop inserts its current point before advancing. Both paired and split arrays equal the existing power-indexed tables. The computed final point supplies the actual giant stride. |
| `BoundedGroupSearch` | 15 | Identity shortcut, soundness, completeness, exact rejection, and exact exponent below the base order. Duplicate group points retain the first baby index. Different arbitrary hashes give the same result. |
| `BoundedTableInsertion` | 10 | Every insertion before the width has an available slot under the half-full capacity bound. Search includes collisions and duplicates; exhaustion is excluded by occupancy, not assumed away. |
| `BoundedProbeCounts` | 7 | Count every occupied, vacant and successful terminal slot in insertion and lookup. Exhausted insertion counts the entire supplied capacity. |
| `BoundedTableCapacity` | 14 | The actual repeated doubling from one terminates and returns the least adequate power of two. Manual integer square root supplies the width. The number of doublings is logarithmic. |
| `BoundedWalkCounts` | 8 | Counted array lookups and insertions refine the actual scans. The counted giant loop returns the original result. Combined probes are at most twice width times capacity. |
| `CanonicalRootCompletion` | 8 | Every odd prime field has a nonresidue in the complete scan from 2. Reused manual Tonelli–Shanks updates therefore complete on squares, reject exactly nonsquares and never exhaust that full budget. |
| `CanonicalRootSource` | 9 | The actual manual numeric root, including zero and both signs, equals the canonical field-root specification. The point lift constructed from it equals the existing canonical point specification. |
| `CanonicalPointKey` | 5 | Both coordinate-key layouts are injective, infinity is tagged separately, finite coordinates are canonical, and their explicit XOR hashes agree. |
| `CoordinateSourceScan` | 8 | The monotone cursor returns the first accepted payload and the next cursor. Earlier coordinates are rejected, work is bounded, exhaustion counts exactly, and one field-length scan covers every canonical coordinate. |
| `ConfiguredGroupSearch` | 14 | Compose the source's manual square root, computed constructor, exact allocation size, actual walks and identity shortcut. No supplied capacity certificate remains. Both configured routes equal the finite reference search. |
| `ConfiguredCurveSearch` | 7 | Additive-group instances and the certified published prime-order base cover every 32-bit interval. General interval subtraction returns the exact offset in both layouts. |
| `ConfiguredSearchCounts` | 7 | Actual counted configured variants return the same answers. They satisfy worst-case bounds without a hash-distribution premise. |

## Deterministic correctness and work

For arbitrary `CommGroup G`, decidable equality, nonnegative bound `u` and
any hash, the configured search equals the already-proved finite
`boundedLog`. It returns a sound exponent at most `u`; it returns `none`
if and only if no such exponent exists. Completeness includes repeated
group points and small orders. The exact original exponent is returned
when `u < orderOf base`. An identity target returns zero immediately.
The additive formulation has the corresponding `addOrderOf` condition.

Let `w = floor(sqrt(u)) + 1`. The constructor computes the least power of
two `c >= 2*w`; it proves `c < 4*w`. Its doubling count is at most
`log2(2*w)+1`. The configured program obtains its width from the proved
manual Newton integer square root. Neither a successful insertion nor a
preconfigured table is supplied as a hypothesis.

There are at most `w*c` baby insertion probes and `w*c` giant lookup
probes: at most `2*w*c < 8*w^2` slot examinations. This is a conservative
worst-case bound with all hash collisions. It is **not** a claim of
expected constant-time hashing, square-root worst-case runtime, native
wall time, or a bit-work bound for field/scalar arithmetic.

For every `u <= 2^32-1`, `w <= 65536`, `c <= 131072`, and at most seventeen
doublings suffice. Allocation and table indices fit a signed 32-bit
integer in this domain. Worst-case table probes are at most
17,179,869,184. Practical hashing can be far faster; no such average-case
assumption is needed by the proof. The published base's certified order
exceeds the full interval, so every scalar in that domain is returned
exactly, including zero. This universal result subsumes its fixed scalar
instances without executing an enormous table inside Lean.

## Coordinate and root scope

The coordinate test is an arbitrary mathematical partial function. The
scan records its first accepted payload and next cursor exactly. A scan
over one field length succeeds if an accepted canonical coordinate exists;
otherwise rejection is exact. This does not assert that an arbitrary
fault predicate has an accepted point or a particular density.

The manual Tonelli route has an unconditional totality theorem for odd
prime fields with a full nonresidue budget `p-2`. That is a finite
mathematical bound, not a claim that scanning a whole large field is
practical or that a shorter native budget cannot exhaust. The canonical
numeric choice `min(root,p-root)` matches the field sign specification,
which connects the manual root to the point-lift theorem. Point proofs
use the existing mathematical elliptic-curve representation; the source's
native addition/inversion adapter remains separate.

All the results above are deterministic. No random hash law, random
oracle, nonresidue success hypothesis, SHA-256 distribution, supplied root,
successful table or probability assumption is introduced. The broader
parent challenge row remains delegated for its protocol and native
execution obligations.


The follow-on [M13 affine group-arithmetic gate](AFFINE_GROUP_ARITHMETIC.md)
now closes the pure mathematical affine-addition/inverse and signed-scalar
layer too, including canonical coordinates and the actual membership guard.
Native compiler/runtime and protocol composition remain separate.
