# Challenge 66: full-width mathematical gate

Status: **open**. This document concerns the maximal 125-bit scalar domain.
The current Python and C# executables use the fixed 32-bit secret
`0xD3A5B79D`, a `2^23` coordinate limit and a 32-bit offline suffix limit.
Their established fixed-source result is a different domain.

## Checked mathematical results

- `Fault66FullWidthOfflineCompletion.partial_scan_125bit_offline_total`
  proves exact recovery from any sound prefix for a canonical 125-bit scalar
  if bounded discrete logarithm is allowed after exhaustion.
  `offline_baby_table_width` bounds the worst-case table by `2^62` entries.
  This is a correctness fallback, not a practical full-width work bound.
- `Fault66FullWidthAcceptedResult.full_123_stage_result_at_limit` joins a
  sound, increasing accepted-witness schedule across all 123 inferred bits,
  bounds the final cursor by the supplied limit, and resolves the final bit
  against the public point. The `2^23` and `2^26` specializations pass their
  exact-name Lean audits.
- `Fault66FullBudget.full_length_adaptive_tree_budget` proves the old
  `2^-128` union bound under a **strong cardinality premise**: at every
  history, at least one of 512 uniform choices stops. It proves no such
  property for the deterministic SHA-256 predicate.

All new exact-name checks used Lean 4.35.0-rc3, `-M 2048`, warnings as
errors and only standard axioms.

## Why the old hazard premise cannot be inferred from uniform hashes

`Fault66IdealHazardCounterexample` certifies that
`2^124 + (2^9 - 1)` is a canonical 125-bit scalar and that its source-shaped
trace executes **133 fault tests**. In an ideal model where the required
tested pairs have distinct independent uniform 6-bit fault outcomes, a
candidate accepted by the no-fault oracle needs those 133 outcomes clear
and a specified wrong-branch fault. Its success probability is at most

`63^133 / 64^134 < 1/512`.

The final inequality is kernel checked as `512 * 63^133 < 64^134`.
Additional classifier requirements can only reduce success. This is a
counterexample to deriving a universal `1/512` per-candidate lower bound
from an ideal uniform-hash story. It does **not** establish the actual
distribution of SHA-256 on the source's curve-point inputs. The old
cardinality premise is stronger still: independent random outputs do not
guarantee that every group of 512 choices contains a success.

## A conditional allocation with more slack

`Fault66RebudgetedFullWidth` proves that, **if** at every reached history
at most 4,095 of 4,096 uniform choices continue, then 430,080 trials per
stage across 123 stages give a combined exhaustion probability at most
`2^-128`. The exact allocation is **52,899,840** coordinates, within
`2^26 - 1`. Its generic adaptive-tree theorem proves the bound under the
stated premise. This is a mathematical budget, not evidence that the actual
source meets the premise. It exceeds the current host limit of `2^23`.

## Remaining acceptance gate

1. Establish a reached-history success law for the actual finite source,
   or adopt an explicit source model with a justified conditional law. The
   law must include point availability, classifier acceptance and the full
   no-fault observation. A marginal fault rate is insufficient.
2. Derive a practical bit-work price for the complete candidate scan,
   including point construction, SHA-256 evaluation, curve operations and
   all exhausted paths. The current 125-bit offline fallback is exact but
   has an infeasible worst-case table.
3. Join the established 123-stage output theorem, the chosen law, the work
   price and the corresponding Python/C# source domain. The current hosts
   have not adopted a 125-bit run or the larger conditional budget.

The 125-bit result remains open until these steps are proved on the same
domain. No inference from the fixed 32-bit fixture or an unrelated signed
producer is used as a substitute.
