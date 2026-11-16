# P41-R1: observable arithmetic

The [receipt](benchmarks/p41-observation-math-proofs.json) accepts **P41-R1**
with **50 new declarations in three modules** and a joined literal-name,
standard-axiom audit. Its exact import closure contains 155 sources,
including the audit. P41-R2, P41-R3, the P41 paper map and the complete
historical recovery claim remain open. This does not change the published
combined 8,691-name baseline.

## Mathematical interface and domains

The source is the existing manual, bounded `P256ScalarComplete.run` API.
It computes the complete table, 52-window word extraction, signed lookup,
raw point operations and conditional copies; a successful output is not an
input hypothesis. Its exact word/range/source refinements are reused.

For any field of characteristic the proved P-256 prime, the raw Montgomery
coordinates are decoded and Jacobian-normalized. The comparison uses an
`Option (Option (F × F))`:

| Value | Meaning |
| --- | --- |
| `none` | The bounded raw API rejected its input. |
| `some none` | A returned raw point normalizes to projective infinity. |
| `some (some (x,y))` | The returned affine pair, including a possibly invalid finite output. |

Finite invalid output is never converted into a fictitious group point.
The full comparison rejects every output with no group representation.
An x-only comparison deliberately does not validate its discarded ordinate.
Binding a real application's response to one of these mathematical
projections is a separate native/protocol interpretation obligation.

The theorems admit every bounded raw input and scalar below `2^256`; the
canonical group-scalar domain is a subset. Field/group conclusions retain
the input representation and every computed geometric check. Zero scalar
and raw infinity have unconditional returned-infinity theorems on their
bounded API domain, without assuming table or reached field checks pass.

## Exact result map

| Source / endpoints | Proved statement and retained guard |
| --- | --- |
| `P256ObservationCoordinates.full_match_group_iff`, `normalize_infinity_iff`, `normalize_finite` | Full normalized comparison is exactly the existing group representation relation; infinity is exactly zero z residue, and the finite branch uses the explicit nonzero denominator. |
| `encoded_x_equal_iff`, `represented_x_match_iff`, `represented_full_match_iff` | For represented group points, equal x means equality or negation. Full equality distinguishes the two whenever they differ. Zero/infinity are included. |
| `invalid_representation_does_not_match`, `negative_is_x_indistinguishable`, `nontrivial_negative_fails_full_match` | Invalid representations fail full comparison. Opposite non-self-negative points demonstrate the exact loss of sign information in x-only observations. |
| `P256ScalarObservation.normalized_run_exact`, `normalized_run_rejection_iff`, `full_run_agreement_iff`, `x_run_agreement_iff` | The actual complete raw API supplies the normalized result. Rejection has its exact input-domain iff. Full/x comparison is characterized directly from that raw computation, without a safe-output premise. |
| `checked_full_agreement`, `checked_x_agreement`, `observed_full_failure_requires_failed_check` | The existing computed geometric domain is sufficient for a correct observation. An observed error requires a failed check on the represented, bounded input domain. The converse is not asserted. |
| `scalar_zero_normalizes_to_infinity`, `infinity_input_normalizes_to_infinity` | The actual caller's zero-scalar and infinity branches return infinity, including discarded arithmetic, with all API bounds explicit. |
| `known_log_full_comparison_exact`, `known_log_x_comparison_exact` | Computing the expected shared result from a known point multiplier and public point gives exactly the same mathematical comparison as simulating the scalar. These equalities do not assume the vulnerable scalar computation is correct. |
| `checked_signed_step_observation` | The actual raw step agrees with its signed group transition on its computed branch-sensitive domain, including five doubles, zero digits, both signs and the low-word control aliases. |
| `P256ObservationCertificate.normalize_equal_of_residues`, `subtraction_ordinate_normalizes_identically`, `triggered_subtraction_need_not_change_observation` | A triggered raw subtraction differs as an integer but initially retains its field value and normalized coordinates. A register flag alone cannot certify an observable difference. |
| `divergent_infinity_ordinate_is_unobservable` | Even a proved changed ordinate residue can be irrelevant at infinity. This is a mathematical counterexample to the general implication; it does not assert that a particular scalar trace reaches the constructed state. |
| `Probe`, `shared_full_response_eq_simulation`, `shared_x_response_eq_simulation`, `probe_scalar_domain` | A probe carries a bounded raw input and its actual known-multiple representation. For the true public scalar, the shared full/x response exactly equals the complete raw simulation, including erroneous output. |
| `check_pattern_iff`, positive/negative exclusion and actual-label retention | The executable finite checker evaluates the complete modeled outcome for every supplied scalar. Its accepted pattern preserves the true label and justifies exclusion for either response when the true scalar is covered. |

**Do not require the geometric check to pass for the vulnerable simulation.**
That would discard every observable failure. The raw outcome is computed
on all bounded inputs; the check only certifies reference-correct branches.
Likewise, a failed check is not itself evidence of an incorrect output.

## Certificate coverage and the next proof round

`checkPattern` covers exactly its supplied finite scalar list. Coverage of
every possible suffix in an adaptive signed-prefix region is not proved
by checking representatives or a fixed fixture. The true-scalar membership
premise is explicit in every retention/exclusion result. No suffix-stability,
no-reconvergence or field/point-distribution assumption was introduced.

R2 must construct the actual finite signed controller, derive its candidate
and region coverage, preserve initial/leading-zero alternatives, and prove
readout/exhaustion. These obligations cannot be hidden in the protocol
binding or satisfied by enumerating every 256-bit scalar. R3 then owns the
whole wrong-or-no-answer event, quantitative laws, integer allocation and
complete work; no new historical recovery probability is claimed here.

## Verification and resources

```text
python -X utf8 outputs/research/mathematics/checkpoint_p41_observation.py verify
```

All final source checks and the joined query use Lean 4.35.0-rc3, `-M2048`
and one owned compiler. Source checks have zero diagnostics. The measured
6144 MiB OS envelope follows the accepted full-import baseline; exact
peaks, compiler times and retained development failures are in the receipt.
The three final source checks take 57.976 compiler seconds. A slower
intermediate import check and all elaboration/linter repairs remain recorded.
No native challenge/protocol code was executed or changed.
