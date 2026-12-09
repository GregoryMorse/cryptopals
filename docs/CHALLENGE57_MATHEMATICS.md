# Challenge 57 mathematical acceptance

**Current status index, 2026-12-09:** [Closure ledger](CURRENT_STATUS.md). The mathematical client and finite-source whole bound below are checked; challenge 57 remains unaccepted pending actual Python/C# source correspondence and release evidence.

The new mathematical client takes public bases, the complete derived-tag
function, observed tags, a public generator/value, the scalar bound and the
computed factor plan. The secret appears only in correctness statements.
It performs incremental first-match scans, the handwritten generalized CRT,
canonical range checks and final public-power verification. It neither imports
nor uses the protected `SubgroupHost57` draft. Python/C# source interpretation
and execution remain a separate handoff.

`SubgroupReadout57.complete_client` proves the complete return for every
admitted group, exact-order base family and honest observation, under the
displayed wrong-versus-true tag separation condition. Moduli need not be
pairwise coprime: the source fold computes the LCM and retains all compatible
integer solutions. The public scalar interval lies within that LCM, making
the returned canonical representative unique. Both range and public-value
guards are derived; no successful CRT answer or final guard is supplied.

The full matching-residue list always contains the actual residue, including
when other guesses share its tag. On the separation domain every retained
match is the actual residue, and the finite first-match scan returns it.
Outside that domain, any wrong first match, subsequent CRT conflict, absent
answer or rejected final public check belongs to the full tag-failure union.
The proof uses wrong-versus-true comparisons, rather than demanding injectivity
of every pair in the subgroup.

## Computed official admissions and finite work

The accepted `SubgroupPlan57` program computes the selected twelve-factor
prefix from the public cofactor with a 32,768-candidate trial-divisor budget.
It stops when the product is sufficiently wide. Its actual first accepted
seed is computed, and every selected projected element has its exact order.
`computed_seed_base_value` connects the seed program's result to the actual
manual modular-power value of the certified group element.

The counted seed loop refines the accepted source and uses at most four
tests for each selected order: **48 seed tests total**. The incremental tag
scans use at most **268,069 comparisons and twelve observations**. The counted
manual CRT fold refines the source and uses at most **twelve updates**, counting
a rejected update when one occurs. Integer Euclid/inverse operations are the
existing terminating handwritten functions; these units are not elementary
bit-operation, instruction or physical-runtime bounds. Exact positive moduli,
computed order witnesses and the wide LCM exclude selection exhaustion on the
official deterministic admission domain.

## Whole engineering probability

The new `wholeFailure` event is the actual client result differing from the
correct scalar, including `none`. `whole_failure_covered` proves pointwise
containment in the union of wrong-versus-true tag comparisons. There are
exactly **268,057** such comparisons. The probability proof assumes no
independence between them.

The explicit full-service pair premise is that each distinct wrong/true
shared-value pair has collision mass at most **2*2^-256**. This can either be
supplied directly for the whole service or derived using
`derived_service_pair_bound`: one 2^-256 allocation for KDF equality, plus
one for equal final tags while the derived keys differ. The union proof
does not silently discard the KDF term or infer distinct derived keys from
distinct shared values. `distinct_wrong_power` and the manual encoding
injection justify distinct inputs where those component premises are used.

The complete tag union is bounded by `536114*2^-256`, hence below `2^-128`.
`whole_probability_bound` transfers it to the actual whole client. Honest
observation and exact-order/range admissions remain visible. This is a finite
uniform input model with a displayed full-tag pair law; it does not prove
SHA-256/HMAC collision resistance or a physical entropy law. No calibration,
randomized element-generation fallback or omitted search-exhaustion event
is present on the displayed official domain.

## Evidence and separate handoff

The new readout, work and probability sources and the joined exact-name query
receive fresh Lean 4.35.0-rc3 checks, reusing unchanged exact-hash prerequisites.
The initial 2 GiB Windows job exceeded its cap while loading Mathlib. The
contained-import failure is retained; final checks use Lean's 2 GiB internal
cap with a measured 3 GiB Windows job envelope. Source/name/axiom evidence and
failed development snapshots are retained in the mathematical receipt.

The native owner must bind its complete KDF/tag observation, selected bases,
residue scans, manual CRT, canonical range and public-key guard to this result,
and check both native manual/reference routes. No protected file was read,
imported, changed, staged or executed by this pass; each was checked by hash.
The complete repository goal and final combined release remain open.

```text
python -X utf8 scripts/check_subgroup_readout57.py verify
python -X utf8 scripts/check_subgroup57_mathematics.py verify
```
