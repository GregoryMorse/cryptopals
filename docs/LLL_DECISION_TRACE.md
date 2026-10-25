# Checked LLL decisions and exact row replay

Eight source/audit pairs add **87** endpoints. All mathematical bodies
compile on Lean 4.35.0-rc3 with `-M 2048` and zero diagnostics. The expanded
gate now passes **1,499 exact endpoints**, Lake freshness across **718 local
modules**, and all **725 pinned input hashes**. Only `propext`, `Quot.sound`
and `Classical.choice` occur. Focused targets and its relevant dependency-family query use
2 GiB; retained dependency caps are unchanged. Source checkpoint: `4c3a69a`.
See the [completed receipt](benchmarks/mathematics-first-proofs.json).

**M06.3b.1's general mathematical checker and composition are closed.
M06.3b.2's full published numerical certificate is closed.**
The [bounded construction and exact domain](LLL_BOUNDED_CERTIFICATE.md)
prove the actual 9,966-round output, operation receipt and row-one target
at 2 GiB, plus a general finite-certificate readout theorem.
This continues [LLL basis quality](LLL_QUALITY.md). It concerns exact
arithmetic execution and lattice geometry.

| Module | Endpoints | Result |
|---|---:|---|
| `LllDescendingTrace62` | 10 | An accepted descending list is exactly the computed list, with every index and nearest integer checked. It includes zero decisions; their omission from sparse replay preserves the full state. |
| `LllIterationTrace62` | 12 | An accepted full round is exactly the computed round and outer iteration, with the actual Lovasz outcome and index transition. |
| `LllTraceVerification62` | 9 | Complete trace acceptance gives the unique execution, final state, exact iteration count, admissible replay and operation-count bound. Unfinished and extra-round schedules reject. |
| `LllComputedTrace62` | 11 | The source computes an accepting complete decision trace using the same decreasing measure, with no supplied successful schedule. Its sparse instructions replay to the actual total output. |
| `LllTraceArrayBridge62` | 12 | Sparse instructions are nonzero reductions or swaps. The exact nested-array replay is identified with the computed basis, including the reversed constructor order of array swaps. |
| `ConcreteLll62DirectionObstruction` | 8 | The fixed lattice has a shorter vector outside the specified witness's direction. Even the meaningful first-vector direction gap is false for this target. |
| `LllTraceControls62` | 18 | Kernel-reduced positive and rejection controls cover both half signs, zero skips, wrong indices/multiples/branches, incomplete schedules and extra rounds; exact small output rows and iteration count are checked. |
| `ConcreteLll62DecisionTrace` | 7 | Published instances, finite trace bounds, and one executable certificate guard sufficient to identify the actual source output and its row-one witness. |

## Decisions include every zero and forward move

The old row receipt records only nonzero reductions and swaps. That is
sufficient to certify integer row replay and lattice preservation, but
does not by itself prove that rounding and Lovasz selected those operations.
The complete decision format records each outer row index, every descending
previous index and integer multiple, and whether the round exchanges rows.

The descending checker enforces exact order and exact ties-away-from-zero
rounding. Missing, surplus, reordered or incorrect choices reject.
An accepted round must have the actual Lovasz outcome. A forward round
emits no swap, but its index move is still checked. Flattening complete
records filters out zero reductions and retains the nonzero operations
in their original order.

The full checker terminates structurally on its supplied finite list.
It accepts an empty tail only when the outer loop has ended. A further
round after that point rejects. Its accepted execution is unique, and
the number of records equals the actual iteration count. Sparse operations
are at most `rows * iterations`.

The source also computes its own complete trace by the already proved
well-founded measure. This trace always accepts, replays to the computed
output and has its exact iteration count. These endpoints have no supplied
successful schedule or proposed final basis as an input. Optional trace
allocation/serialization remains outside the earlier default-untraced
bit-work model.

## Exact array composition and the finite published gate

The array bridge transports the exact basis, rather than only its lattice.
It handles the fact that the array swap constructor names the right row
first, whereas the typed instruction names the left row first. Swap
symmetry discharges that difference. Shape and valid-index checks are
preserved throughout replay.

For the published input, the source-generated trace has at most 30,008,221
rounds and 660,180,862 sparse operations. These are conservative proved
bounds, not observed counts or runtime predictions.

`ConcreteLll62DecisionTrace.matchesReceipt` is one executable Boolean:
the complete supplied schedule must accept, and its sparse instructions
must equal the existing certified receipt. Its success implies equality
of the actual source basis with the receipt's final basis, and the exact
row-one witness. No proposed successful output is part of this guard.

An untrusted local mathematical generator proposes 9,966 rounds, 106,380
rounding decisions, 95,956 zero decisions and 4,993 swaps. Its 15,417 emitted
operations and complete final integer matrix match the pinned receipt.
The complete bounded Lean certificate now checks those decisions and
the operation-stage correspondence, deriving the actual source output
and its row-one witness. Generation alone is not the proof. Reproduce
the checked sources and audit using the commands in the
[bounded proof map](LLL_BOUNDED_CERTIFICATE.md).

The historical monolithic attempt used a 120-second deadline and 2,048 MiB limit; it
failed with Lean's interpreter memory exception after **61.105 seconds**.
The [numerical-gate status receipt](benchmarks/lll-decision-certificate-status.json)
retains the original failed probe and now records the passing bounded
construction, final source hash and expanded mathematical audit. Do not repeat that monolithic attempt unchanged.

The symbolic wrappers keep concrete trace values opaque where needed.
Early proof terms caused Lean to evaluate the entire concrete loop while
checking otherwise symbolic bounds and hit the 2 GiB limit. Direct
instantiation of generic replay/count theorems avoids that evaluation;
all final source bodies compile under the original limit.

## The fixed witness cannot satisfy a first-vector gap

The earlier quality checkpoint corrected an excessively strong all-vector
gap: excluding only zero and the two signs is impossible from dimension
six because of the doubled vector. The meaningful direction gap excludes
all integer multiples and is useful on lattices satisfying it.

This checkpoint proves a further **fixed-input** obstruction. The certified
integer replay contains the vector with `-q` in coordinate 20 and zero in
every other coordinate. It belongs to the original lattice and has squared
length `q^2`. The specified witness has coordinate 21 equal to `q`, so its
squared length is at least `q^2`. The shorter vector cannot be an integer
multiple of that witness: its final coordinate is zero and it is nonzero.
Since `(50/37)^21 >= 1`, this contradicts the direction-gap inequality.

Thus the first-vector direction gap is **false** for this specified
witness. It must not become an assumed success premise for the fixed
dataset. The existing witness is at row 1, and exact decision/receipt
composition preserves that fact. This is a proof-premise correction,
not an attributed research-paper erratum.

## Completed numerical gate and next order

The full schedule, initial-source equality, bounded segment endpoints,
exact operation-stage correspondence and final source composition now pass.
The general wider readout theorem has an explicit, proved finite geometric
domain. See [the complete proof map](LLL_BOUNDED_CERTIFICATE.md).

M06's stated mathematical scope is closed. Continue to M07's polynomial
factorization loops, then the remaining binary linear-algebra tasks in
[the mathematics queue](MATHEMATICAL_GAPS.md). Mixed parent challenge rows
and the repository-wide release audit remain separate.
