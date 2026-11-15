# P25/P26/P27/P31 mathematical scope acceptance

The [four-paper receipt](benchmarks/paper-scope-p25-p27-p31.json) closes
**R10.4c.1 / C1-C3** on the stated mathematical domains. It maps 24 result
bundles to exact source declarations and accepted source/name evidence.
The selected graph excludes all six protected delegated drafts. No global
challenge runner, protocol or oracle was executed during this acceptance.

## Required subsets

| Paper | Required mathematical subset | Exact boundary |
| --- | --- | --- |
| P25, Pollard 1978 | Section 3 finite jump/distance invariants, collision reconstruction, stopping, validation and interval completion. | The landing/expected-work analysis is approximate. The guaranteed route includes the capped walk and deterministic shifted BSGS, with separate work and storage prices. Rho/factorization applications are outside this subset. |
| P26, Shanks/Pohlig-Hellman | Complete first-insert BSGS, exact order projection, general prime-power digit lifting and manual CRT reconstruction. | Prime factors give the paper's specialization; the proof also covers composite radices and overlapping full-LCM factors. All exact-order, coverage, range and final-power guards remain visible. |
| P27, Antipa et al. | Prime-field short-curve coefficient reuse, membership/identity/order validation, finite point selection and complete signed-residue reconstruction. | Arithmetic membership admits infinity; public nonidentity and subgroup checks are separate. The chosen challenge route retains signs and completes/verifies candidates; the paper's larger CRT-on-squares reconstruction is a different variant. Protocol examples, binary curves and tag interpretation are not claimed proved here. |
| P31, Montgomery/EFD | Used doubling/differential formulas, bit invariant, integer refinement, infinity, coordinate change, quadratic twist/order relation and complete sign handling. | General coordinate facts retain their exact geometric/width domains. Universal exact sign release now uses the additional parity observation; an odd combined residue alone is insufficient. Factorization and X25519 implementations are outside this subset. |

The original scanned Montgomery formula pages were visually checked against
the program and EFD. Pollard section 3, Pohlig-Hellman III-IV and the Antipa
validation/coordinate sections were reviewed from primary text. Source URLs,
exact locations, the scanned-PDF hash and removed-copy hashes are retained
in `outputs/research/mathematics/group-primary-formula-review.json`.
The temporary PDF, extracted text and rendered pages were removed.
No new paper erratum is asserted by this review.

## Repairs completed before acceptance

1. [General prime-power lifting](GROUP_PRIME_POWER_WORK.md): 21 checked
   endpoints and matching manual/reference Python/C# arithmetic. Every digit
   is computed from the target; CRT and final verification cover the full
   admitted domain, including trivial order and overlapping factors.
2. [Finite interval walks](GROUP_INTERVAL_WALK_WORK.md): 20 new checked
   endpoints for actual tame/wild distance updates, collision return and
   complete shifted BSGS. Finite exhaustion is included in the complete
   deterministic route. A supplied arbitrary fast candidate alone was
   insufficient paper coverage; the walk is now modeled explicitly.
3. [Universal sign separation](GROUP_SIGN_PARITY_WORK.md): 31 new checked
   endpoints. An exact ambiguous pair proves the old odd-order observation
   set insufficient for all scalars. The full-width manual ladder at `u=1`
   supplies parity; computed sign selection and tagged zero/infinity
   completion return the exact scalar throughout the admitted canonical
   domain. The wrong-or-no-result event is empty for correct observations.
   The tag classifier cannot reject a valid two-value observation, and its
   complete error event is contained in a candidate-observation collision.
   The exact union-budget arithmetic includes two extra comparisons.

The generic group/coordinate scopes reuse accepted exact-source evidence.
Forty-seven older required declarations receive a fresh exact-name query;
the two original interval/primality source files absent from the selected
baseline are also freshly source-checked. Their retained lower-cap failures
justify the documented larger OS caps. Every final new/refreshed source
check has zero diagnostics. Four component queries are fresh; this receipt
is their scoped mapping/union, not a fresh combined query/source build.
The published baseline remains 8,691 until R11.

## Failure, cost and integration boundaries

The complete interval and digit-lifting programs have no mathematical
wrong/no-result event on their exact-order/coverage domains. Point/root
selection keeps its finite-witness and filter premises; no random density
is inferred. Both coordinate signs, coincident roots, overlapping CRT
moduli and all actual finite completion guards remain in the exact types.

Walk updates, BSGS table/probe iterations, worst-case concrete slot probes,
manual-root iterations, field arithmetic and physical time are distinct
units. Complete fallback memory is included in its route description.
A square-root table width does not prove square-root worst-case hashing
time, and no paper optimized average is assigned to another schedule.

The new sign source is mathematical code. Its
[native/oracle handoff](GROUP_SIGN_PARITY_WORK.md#separate-nativeoracle-handoff)
still requires the extra observation, the actual representation/tag adapter
and its full comparison count/law. The new tag-budget inequality is
`1,418,038 * 2^128 <= 2^256` under an explicit wrong-tag law; that law is
not proved for HMAC here. The original published-secret theorem remains
valid with its correctly classified transcript premise. This acceptance
does not close an unedited native parent or the whole 1-66 objective.

The full Schoof/SEA/eta constructions remain accepted on their existing
domains. Their required paper/result/cost mapping is the next unit,
**R10.4c.2**, followed by lattices and the thirteen-paper join.

```text
python -X utf8 outputs/research/mathematics/checkpoint_group_curve_scope.py verify
```
