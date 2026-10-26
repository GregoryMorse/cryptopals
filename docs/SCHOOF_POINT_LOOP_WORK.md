# Complete scalar and candidate-loop mathematics

**A6d.2b.3 closes 33 endpoints in four source/audit pairs.** All four
sources compile without diagnostics on Lean 4.35.0-rc3 at **2048 MiB**.
Source checkpoint: a50a4599.

The combined current-source audit passes **5,450 exact endpoints** across
**2,154 local source/audit modules**, with **2,161 main source pins** current
and standard axioms only. All **50 focused receipts** are current.

The complete scalar, target-add and candidate-scan reports compose the
[point branches](SCHOOF_POINT_BRANCH_WORK.md). Every reached operation
retains its arithmetic state, reciprocal/cubic cache, certified units and
work, including a later split. The complete prepared attempt remains
**A6d.2b.4**: its starting point, Frobenius projection and runtime contracts
must still be derived from actual construction.

The remainder's value and domain are proved here. Charging the caller's
remainder computation, initial point/property reads and scan-local
initialization belongs to that full prepared-attempt composition.

## Exact proof map

| Module | Endpoints | Mathematical result |
| --- | ---: | --- |
| [SchoofCandidateListWork](../lean/SchoofCandidateListWork.lean) | 7 | Manual reverse and copy/control work; bounded match insertion; exact ordered-list meaning; missing, unique and multiple selection, with both directions of the singleton/rejection characterizations. |
| [SchoofPointScalarWork](../lean/SchoofPointScalarWork.lean) | 8 | Charged sequential control, exact source scalar-loop erasure, binary-size descent, complete state/shape/query/work composition, initialization and the exact failed coordinate. Includes the final unused base doubling. |
| [SchoofPointScanWork](../lean/SchoofPointScanWork.lean) | 7 | Complete comparisons, immediate match insertion, candidate additions and the omitted final addition. Derive index/list bounds, reverse exactly once, recover the original ordered match list and preserve each failed query. |
| [SchoofPointTraceWork](../lean/SchoofPointTraceWork.lean) | 11 | Prove the nonnegative integer remainder domain; compose scalar, target addition, scan and explicit unique-match selection. Derive selected bounds, exact list/selection erasure, rejection equivalence, the positive-ell query formula and the bridge to established geometric trace correctness. |

Every theorem name and its axiom dependencies are recorded in
[the proof receipt](benchmarks/schoof-point-loop-work-proofs.json).
[The native receipt](benchmarks/schoof-point-loop-work-checks.json) pins
the source methods, isolated scan bodies and independent reports.

## Reached control and manual lists

The scalar contract is nonnegative. At the actual trace caller, positive
integer ell and the nonnegative field characteristic give a remainder in
the proved natural domain. Negative private scalar calls are outside this
contract; Python and C# have different behavior there. The full source
trace caller also requires positive ell. A zero-length isolated scan is
well defined and rejects for having no match.

Each loop test is charged before its selected branch. Scalar parity work
precedes the optional accumulator addition. The base doubles on every
completed binary iteration, including the last. The shift is charged only
after that double returns. An earlier split skips every subsequent call.

The scan compares a candidate, records any match, then tests whether another
candidate is needed. It omits the final unused addition. A reversed-prefix
manual collector stores each index immediately; a final manual reversal
restores source order. An addition or comparison that later splits cannot
discard work already spent storing earlier matches. The reversal theorem
also accounts for copying every stored index, including its bit width.

Selection examines whether the result is empty, a singleton or has at
least two entries. Its explicit mathematical result preserves all three
cases. A rejected match count is never encoded as a coordinate split.
The two iff theorems prove that a unique result is exactly a singleton
reference list and rejection is exactly a non-singleton reference list.

## Complete envelopes

Let A, D and S denote the existing complete addition, doubling and equality
arithmetic envelopes. Let b be the nonnegative scalar's binary size, and
let u be the binary size of the scan length L. The scalar loop has

~~~text
LoopWork = 19 + b*(A + D + 2*b + 12)
ScaleWork = 16 + LoopWork + 1
ScaleQueries <= 8*b.
~~~

The manual candidate scan has

~~~text
ReverseWork = 2 + L*(u + 4)
ScanWork = u + 2 + ReverseWork + 1 + L*(S + A + 4*u + 24)
ScanQueries <= max(10*L - 6, 0).
~~~

The arithmetic envelope permits an addition at each candidate; the
generated execution omits the last one. The tighter query bound also
omits it. Every actual unsuccessful prefix is included in the same bound.

For a positive auxiliary prime ell and b = size(characteristic mod ell),
the composed trace has at most **8*b + 10*ell** queries. Its arithmetic
envelope is ScaleWork + A + ScanWork + 2, with a further size(ell)+7 for
selection and its enclosing bind. Query costs compose through the existing
monotone cache-growth envelope and state potential. No successful inverse,
successful point attempt or supplied execution trace is a premise.

## Native mathematical evidence

~~~text
python scripts/check_schoof_point_loop_work.py
python scripts/check_mathematical_proofs.py --refresh
python -m pytest tests/test_mathematical_configuration.py -q
~~~

Eight retained sessions run **504 calls per language**: **224 scalar**
calls and **280 scans**. They include zero, one and multiple matches, zero
and sparse/dense-bit scalars, infinity, nonunit coordinate rejections,
small characteristics and a 127-bit field, and modulus degrees through 97.
There are **121 split results**, including **21 after an earlier match**;
successful scans include **144 empty, 68 singleton and 31 multiple** lists.

Original and instrumented Python/C# loops agree with independently
composed mathematical reports on returned values, rejection, exact split
coordinates, every point/polynomial/cache event, immediate match emission
and retained reducer/unit state. Both native arithmetic policies are checked.
The numerical evidence covers the isolated source scalar/scan loops; the
universal Lean composition also covers the target addition and selection.
Native allocator, ABI, hash-table implementation, diagnostic strings and
wall-clock performance are outside the elementary mathematical work model.

## Next mathematical gap

**A6d.2b.4:** derive actual prepared Context, Runtime and GoodPoint contracts
from construction and signed Frobenius projection, then compose preparation
with these reports into one complete attempt. Charge the caller's remainder
computation, initial point/property reads, scan-local initialization and
every abandoned prefix.
After that come factor/sign retries, the classical counter, SEA controller,
actual parameter bounds and the supported asymptotic. These are the six
remaining executable exits in [the ordered queue](SCHOOF_COUNTER_COST_GAPS.md).
Whole Schoof/SEA bit complexity remains open.
