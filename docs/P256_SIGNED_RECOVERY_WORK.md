# P41-R2: complete signed candidate mathematics

**P41-R2 is accepted:** 124 new declarations in eight modules pass fresh
source checks and a joined standard-axiom audit. The complete project import
closure has 569 sources, including all `public import` dependencies and the
audit. Earlier arithmetic, group/order and R1 results are reused by exact
hash. This is not the final combined publication; its baseline stays 8,691.

This package proves an actual bounded mathematical controller for every
canonical scalar of the standard P-256 group, including zero. It takes a
public point, producer state and finite budgets. It receives no secret,
successful scan, known prefix, fixture transcript or proposed recovered key.
The secret occurs in the correctness theorem and its data-event analysis.

## Algorithm and domains

1. Check whether the full public point belongs to scalar zero.
2. Form the next signed labels: initially 1 through 16, then -16 through 16.
   Apply the exact six-bit overlap automaton and canonical numeric bounds.
3. Test all retained one-digit completions against the full public point,
   using independent manual integer Jacobian multiplication and projective
   cross products. A matching completion returns immediately, before any
   point production or oracle request.
4. Otherwise perform at most `m` producer attempts. Each attempt may be
   unavailable, uninformative, or informative. Filter the candidates from
   its response; stop as soon as at most one remains.
5. Advance only a singleton, retaining both the complete learned signed
   sequence and its numeric value. An empty or unresolved set returns no
   answer. Stop after at most 52 stages.

```mermaid
flowchart TD
    A[Check public point for zero] --> B[Form compatible next labels]
    A -->|match| R[Return verified scalar]
    B --> C[Test bounded completions]
    C -->|match| R
    C -->|no match| D[Perform bounded producer attempts]
    D --> E[Filter candidate labels]
    E -->|singleton| F[Append digit and update value]
    F --> B
    E -->|empty or unresolved at cap| N[Return no answer]
```

The representation keeps the original 52-window order and proves its
four-word extraction and final low-window bridge. Removing leading zero
digits preserves the exact scalar. The first *visible* digit is derived
positive; no nonzero top window or declared secret bit length is assumed.
Internal zero runs preserve the overlap state. Both signs and the boundary
digits ±16 retain their actual source constraints.

Compatibility is an exact local window-path test with at most two boundary
states and 64 possible local windows. It is not enumeration of the scalar
space. The retained labels form a bounded superset of possible completions;
not every surviving partial hypothesis is asserted realizable as a complete
canonical key. Every true canonical scalar satisfies all guards. Final
public verification prevents a wrong return even with bad observations.

## Checked result map

| Module | New names | Exact contribution |
| --- | ---: | --- |
| `P256SignedSequence` | 23 | Actual high-to-low digits, exact carry recurrence, Horner evaluation, leading-zero removal, length/range and positivity, scalar-zero iff, and true-prefix numeric bounds. |
| `P256SignedCompatibility` | 17 | Executable 64-value edge checker, two-state propagation, exact path semantics, actual source-window path, zero runs, and compatibility of every true next prefix. |
| `P256SignedCandidateScan` | 16 | Adaptive stateful elimination, unavailable attempts, exact membership from recorded responses, retention/exclusion, singleton derivation, duplicate freedom, finite caps and full budget on unresolved scans. |
| `P256SignedRecovery` | 21 | Actual controller, early public completion, exact source/proceed shape, retained history/value/range/compatibility invariants, arbitrary-data return soundness and complete counted work. |
| `P256SignedRecoveryWord` | 13 | Canonical suffix-region coverage, source-consistent prefix induction and total completion under the recorded good-data event, starting from no learned prefix. |
| `P256SignedPublicCheck` | 7 | Independent manual binary Jacobian multiplication and inversion-free integer cross-product comparison, exactly equivalent to full public-point equality on the admitted scalar domain. |
| `P256SignedRecoveryGroup` | 19 | Exact-order public readout; no wrong key for arbitrary observations; complete standard-curve instantiation; whole failure containment; manual default/reference routes; both raw word bridges; actual R1 full/x response bindings. |
| `P256SignedObservationPolicy` | 8 | Conservative clear-only observations, counted uninformative failed replies, exact true-label rejection event, and the weaker one-sided regional soundness interface. |

`standardRecover` uses the manual verifier. Its execution route contains
integer arithmetic, a 256-bit binary Jacobian loop and modular cross
products; it does not call the vulnerable scalar implementation or a group
scalar library routine. Group scalar multiplication is the independently
proved reference. Both routes are retained and formally related.

Key endpoints include `standard_manual_no_wrong`,
`standard_manual_complete`, `standard_manual_failure_iff_none`,
`standard_manual_failure_requires_bad_data` and `standard_manual_work_bound`.
The real standard base order comes from the already checked generator,
primality, Hasse and Lagrange results; it is not supplied as an assumption
for the concrete corollaries.

## Observation semantics and failure event

The full public point resolves sign at readout even when the observation
profile exposes only x. All arbitrary-data returns are correct on the
displayed canonical/public-point domain. The only possible whole failure
there is **no answer**, including early rejection and exhausted searches.

`GoodAlong` is a mathematical event about the true word and the records
generated along its adaptive path. It is not a runtime input. It requires
truth retention and enough observations to distinguish rivals only while
the bounded public completion cannot already finish. The theorem derives
the successful scan and every successive prefix from these elementary
conditions. Region coverage is proved for every canonical scalar and every
remaining suffix; it is not inferred from representative tests.

The default conservative observation policy ignores a failed reply for
elimination while still counting the oracle query. Its true-label rejection
event is exactly a successful clear reply with a false local prediction.
The optional two-sided policy needs its stronger regional fidelity premise.
Neither a local fault flag nor a few complete-scalar samples establishes
either regional law. No no-reconvergence or population assumption is
silently introduced, and no new paper erratum is asserted.

## Counts and remaining gate

For every producer, including adversarial records, the report proves:

- at most 52 stages;
- at most 33 candidate labels per stage and two overlap states;
- at most `52*m` producer attempts;
- oracle queries no greater than producer attempts;
- at most **1,717** full public tests, including the initial zero test.

The proceed theorem appends exactly one digit, preserves its numeric
evaluation and keeps the next value canonical and structurally compatible.
A successful public readout consumes zero further producer attempts or
oracle queries. Unavailable attempts preserve all candidates and consume
the attempt budget; a queried failed reply is counted separately.

**P41-R3 remains open.** It must bound the actual whole no-answer event,
with explicit integer allocations and per-history laws for availability,
progress and false exclusion. A producer invocation must represent one
bounded attempt, including failed point proposals, rather than hide a
search-until-success loop. Producer arithmetic/storage prices and any
aggregation or calibration belong in that composition. The arbitrary
producer state `S` is not claimed to have a constant storage bound.

This is a Lean mathematical program. Native Python/C# historical producers,
controller adapters, response interpretation and implementation checks
remain explicit handoffs. No native challenge/protocol code changed or ran.
Their implementation should retain the 33 relevant prediction bits, the
complete signed history, availability and separate attempt/query counts,
and use the independent manual full-point verifier.

## Verification and resources

```text
python -X utf8 outputs/research/mathematics/checkpoint_p41_signed_recovery.py verify
```

The [receipt](benchmarks/p41-signed-recovery-math-proofs.json) pins every
literal name, source/import, standard-axiom result and retained build record.
The source graph includes `public import`; its full header list matches the
source-check records, avoiding omission of the Hasse dependencies.

Lean 4.35.0-rc3 checks seven new modules and the joined query at `-M2048`.
The concrete group join requires `-M3072`: its identical-source `-M2048`
interpreter memory failure is retained. All jobs run serially inside a
6144 MiB OS envelope. The maximum final measured use is **4945.832 MiB**;
this is not an OS-level 2 GiB claim. Final source checks total **515.498
seconds**, and the joined query takes **49.231 seconds**. Development
repairs, slower import checks and the failed lower-cap run are preserved.
