# Complete scalar group composition

Checkpoint: 2026-10-26. A3c.2b adds **79 exact endpoints in sixteen
modules**, directly compiled with Lean 4.35.0-rc3 and `-M2048`, without
diagnostics. The combined audit passes **5,291 exact endpoints** across
**2,113 local source/audit modules**, with all **2,120 main pins**
matching. Only `propext`, `Quot.sound` and `Classical.choice` occur,
and the original three family queries use `-M2048`. **A3c.2b is closed for
the stated computed sufficient domain.** See the
[focused receipt](benchmarks/p256-scalar-group-proofs.json).

The theorem describes the actual five-bit variable-point caller from the
[pinned Go source](../data/research/go181/p256_amd64.go). It composes with
the [unconditional bounded raw theorem](P256_RAW_SCALAR.md), the literal
lookup and word windows, and every previously proved point primitive.
Its mathematical domain is computed from actual reached values. No
correct output, canonical replacement state or successful execution is
provided as a premise.

## The precise result

For every bounded raw input representing `P`, and every bounded four-word
scalar `k`, `P256ScalarGroupComplete.complete_integer_group` proves:

```text
check(input, scalar) = true
  implies runIntegers(input, scalar) represents k • P.
```

`complete_word_group` transports this through the actual computed table
Array and word caller: a bounded output exists, the source returns it,
and its decoded raw coordinates represent the same multiple.
`complete_api_group` states successful bounded-integer API return and
the represented group result together.

The checker is a **sufficient mathematical domain**, not an iff for final
correctness. Rejecting a local condition does not assert that the final
output is wrong: errors or exceptional intermediate results can be
discarded. The raw caller remains unchanged and still returns its exact
bounded values outside the group theorem's domain.

## Computed domain, with actual branch priority

The complete checker accepts scalar zero immediately. The actual caller
returns the exact all-zero triple for that scalar, without interpreting
any discarded arithmetic. It also accepts every bounded input with
`z % p = 0`, regardless of its ordinate: the complete table and scalar
program preserve zero projective z residue without any field-range gate.

Otherwise the checker requires the actual table's 129 reached range
conditions and seven reached full-add geometry conditions. These local
conditions prove all sixteen table multiples **without an input-order
assumption**. The earlier order-based table theorem remains available as
a separate sufficient route.

For each of the fifty source-loop steps and the final low step:

| Actual selected branch | Required local mathematical conditions |
| --- | --- |
| Old zero flag is zero | Selected point's standalone sign domain only. All five doublings and the full addition are discarded. |
| Old flag is nonzero, magnitude is zero | Range conditions on the five reached doublings. The sign and addition are discarded. |
| Both are nonzero | The five doubling conditions, selected point's sign domain, seven full-add range conditions and its exact geometric domain. |

The standalone sign domain is `sign % 2^64 = 0`, or `y ≤ p`, or projective
infinity. The last case derives the represented point's equality to the
group identity; it does not claim that the wrapped ordinate itself is
the field negative.

The full-add geometry checker reads the **actual raw** trace's `h` and
`r` residues. Under its reached range gates it is proved equivalent to:
both inputs infinite, or both finite and either their cross-x values
differ, their cross-y values differ, or the left ordinate is zero.
This retains opposite points and coincident vertical tangents, and does
not invent missing single-infinity or equal-point repair branches.

## Source order and signed coefficients

The coefficient model retains the same five doublings, selection,
negation, addition and two copies as the raw source. Its zero-flag
invariant proves that a zero flag implies zero coefficient. The actual
copy choices therefore give the signed Horner step `32*c + digit`.

The fifty-step loop reads positions `249,244,…,4`, after the initial
position `254`. The separate low digit uses the source's shifted low
word and does not update the zero flag. The high-to-low Horner proof
connects these exact positions to the earlier low-to-high Booth
expansion and reconstructs **every unsigned scalar below `2^256`**.
The theorem includes all zero, sign and overlapping-window boundaries;
it is not a fixed-scalar certificate.

The abstract group caller uses the same conditional copies. Integer
coefficient refinement gives its final multiple, and the checked raw
caller refines that abstract group caller at every published state.

## Public byte normalization

The internal API accepts a full unreduced unsigned 256-bit scalar.
The public source's `p256GetScalar` first reads big-endian bytes and
reduces them modulo its chosen group order. These interfaces stay distinct.

The new manual Python/C# routes process each byte's eight bits in source
order. At each bit, `2*r + bit < 2*order`, so at most one subtraction
retains a remainder below the order. The Lean proof covers every bit
prefix, every byte and arbitrary-length byte lists, including empty
input and order one. It proves exact equality to big-endian integer
remainder and a 256-bit result for `0 < order ≤ 2^256`.

The efficient integer decoder/remainder routes remain as references.
`complete_reduced_group` proves the result for the reduced scalar.
`complete_public_group` additionally proves equality to the original
byte scalar's group multiple under the explicit premise `order • P = 0`.
It does not silently assert an arbitrary point's order or primality.
The subsequent [A4 certificate](P256_CURVE_ORDER.md) proves the actual
standard curve order and every point's annihilator, discharging that
premise in `P256PublicConcrete.public_group`.

## Exact proof inventory

| Module | Endpoints | Content |
| --- | ---: | --- |
| `P256ScalarHorner` | 6 | Actual signed digits and complete high-to-low expansion. |
| `P256ScalarCoefficientStep` | 6 | Copy-sensitive integer recurrence and zero invariant. |
| `P256ScalarCoefficientLoop` | 5 | Source positions, prefixes and full coefficient identity. |
| `P256ScalarGroupPrimitives` | 8 | Raw group double/add/sign and infinity interpretation. |
| `P256ScalarIntegerBounds` | 7 | Default lookup, signed points and all raw bounds. |
| `P256ScalarGeometry` | 7 | Computed raw cross-residue domain and field equivalence. |
| `P256ScalarAbstractGroup` | 3 | Exact group caller, trace and scalar identity. |
| `P256ScalarTableGroup` | 2 | Every computed table multiple from local checks. |
| `P256ScalarStepDomain` | 4 | Branch-sensitive checks and selected group output. |
| `P256ScalarTableLookup` | 3 | Bounded computed entries and all selected magnitudes. |
| `P256ScalarGroupLoop` | 4 | Every checked step, recursive loop and final group state. |
| `P256ScalarInfinity` | 4 | Raw multiplication, doubling and addition preserve zero z. |
| `P256ScalarInfinityLoop` | 6 | Complete table/scalar infinity propagation. |
| `P256ScalarGroupComplete` | 4 | Scalar zero and complete integer/word/API group results. |
| `P256ScalarByteReduction` | 6 | Manual bit/byte/list reduction and output width. |
| `P256ScalarPublicGroup` | 4 | Reference agreement, periodicity and public wrapper. |
| **Total** | **79** | **Exact names listed in the sixteen audit modules.** |

## Independent arithmetic checks

The [checker](../scripts/check_p256_scalar_group.py) and
[receipt](benchmarks/p256-scalar-group-checks.json) cover **187 complete
scalars across four Python/C# manual/reference routes**. They include
zero, one, window/word boundaries, maximum scalar, group-order boundaries,
three projective scales of the standard generator, arbitrary raw points,
vertical points, finite noncanonical ordinates and infinity with unsafe
ordinates. The result is **155 accepted group cases**, **32 cases outside
the sufficient domain**, and **5,712 checked published group prefixes**.

The checker independently recomputes the reached raw gates and cross
residues, compares complete source traces, and uses affine group formulas
as an independent reference. **1,593 byte-reduction cases** agree across
all four routes, including all 256 single-byte values at six orders,
boundary integers, empty input and a 1,024-byte input. Both languages
reject the three invalid orders. The isolated C# build uses checked
arithmetic and treats warnings as errors.

These finite checks support implementation consistency. The general
group and reduction results come from the Lean theorems above.

## Scope and handoff

This closes deterministic arithmetic composition only. It asserts no
probability that a sampled state satisfies the local domain, and no
protocol observation, adaptive recovery, native ABI or historical-binary
claim. Those obligations stay in their existing delegated parent rows.
The mathematical proof does not use empirical agreement as a universal
probability bound.
