# Challenge 59: original-entry completion repair

This is a checked counter-completion component for F14, with fourteen exact
theorem names in three fresh source/query checks. Challenge 59 is not
accepted by this document. Challenge 58 is accepted separately in commit
`2c8ccc3e`; challenges 47-48 remain deferred.

## Observed gap

The accepted `SchoofOriginalGeneratedEntry.accepted_order` and
`SEAOriginalGeneratedEntry.accepted_completes` theorems return the actual
original curve cardinality under an **entry-accepted premise**. Their complete
prices include the bounded field sampler's aborts, but a priced abort still
returns no count. `SEAFastReliability59.failure_event_empty` concerns the inner
prime-field counter and does not remove this outer premise. Thus it cannot
alone prove a whole original-entry failure bound including sampler rejection.

This is a completion issue; the accepted torsion, Frobenius, retry, eta,
Elkies/Atkin, centered-CRT, Hasse and complexity mathematics is retained.
The relevant accepted scope is `docs/benchmarks/paper-scope-p28-p30a.json`.

## Bounded repair

`lean/CurveCountReadout59.lean` specifies a manual mathematical alternative:

1. Execute the original Schoof or SEA report, including its actual admission
   predicate, raw byte source, matching policy and finite budgets.
2. Retain a returned count. The existing original-entry theorems prove that
   every returned count is correct on the prime-field domain.
3. After an absent count, execute the discriminant guard and the verified
   generated classical Schoof counter. This counter generates its own
   auxiliary prefix, torsion residues and bounded CRT reconstruction.
4. Charge all original work, the complete fallback work and retained-data
   charges. The wrapper adds one control operation. It never receives a
   correct count, selected eigenvalue, successful retry or geometry callback.

The input domain is an actually certified prime field of characteristic at
least five, nonsingular original signed coefficients, and the stated C#
representability bounds. The actual discriminant guard derives ellipticity.
Primality is an explicit mathematical input domain, never inferred from a
probable-prime Boolean. This repair makes no prime-generation claim for
arbitrary integers and uses no distributional assumption on byte transcripts.
The native owner must implement the specified alternative with certified
field admission, or supply a separate complete probabilistic admission bound.

The central statements are:

- `classical_result` and `sea_result`: every finite sampler transcript and
  configured finite retry budget returns exactly `Nat.card curve.Point`,
  including the point at infinity.
- `classical_work` and `sea_work`: complete work plus retained-data charges
  are at most the original budget plus the generated fallback budget plus
  one. An aborted or discarded first attempt is included.
- `CurveCountFailure59.whole_failure_empty`: for both completed counters,
  the union of wrong and absent results is empty, for every source choice.
  The original-coefficient discriminant and characteristic premises derive
  admission; no successful source-admission premise remains.

## Acceptance sequence

Steps 1-2 are checked by `docs/benchmarks/curve-count59-completion-proofs.json`.
The complete challenge disposition and its readout review in steps 3-4 remain
open. This receipt does not accept F14 or the challenge-59 row.

1. Freshly compile `CurveCountReadout59` and `CurveCountFailure59` with stable
   exact-hash accepted imports. Retain every failed source and cap check.
2. Query every new theorem by literal name and audit its standard axioms.
   Reuse the exact source/name evidence for P27-P30a and their published
   curve cardinalities; do not substitute a known-order fixture for either
   general counting algorithm.
3. Record the precise mathematical/native boundary and actual finite work
   terms in the F14 receipt. Reconcile its original-input result and every
   applicable whole failure event before accepting challenge 59.
   In particular, map P26/P27's point selection, exact-order admissions and
   residue/CRT reconstruction to the challenge-level mathematical readout.
   The generic search/reconstruction theorems retain witness, exact-order,
   observation and coverage premises. A curve-counting bonus alone does not
   discharge those joins or a complete tagged-observation failure law. If a
   required join is absent, record its exact quantified repair in F14 and
   keep the challenge row unaccepted until it is checked.
4. Update the ordered ledger and round plan, run their checks and commit an
   exact owned whitelist. Continue to 60 only after the complete F14 gate.

The first fresh source check exceeded the 2 GiB Windows job cap while loading
an unchanged Mathlib dependency. Its source, diagnostics and measured cap are
retained under `outputs/research/mathematics/curve-count-readout59-*`.
The first 6 GiB retry stopped at an incomplete cached setup group for
`Mathlib.FieldTheory.RatFunc.Luroth`: its installed private data file was
missing from the group. The setup before repair is retained, and the new
runner preserves the complete installed module file group. No mathematical
source or theorem was replaced to address this import-data failure.
The corrected readout now passes with zero diagnostics: 98.067 compiler
seconds, a 3072 MiB internal limit, an 8192 MiB Windows job cap and a measured
5918.906 MiB job peak. Running without filesystem mediation removed much of
the import overhead. The earlier 2048 MiB internal interpreter failure and
the rejected-guard simplification failure are retained. The unneeded pricing
import was removed, reducing the source closure from 2042 to 1975 files.
The whole-failure source also passes with zero diagnostics in 45.868 compiler
seconds (5900.086 MiB job peak). Its rejected draft and input-projection
normalization repair are retained. The driver now reuses the checked direct
parent setup rather than reparsing every transitive setup; source/import
hash guards remain intact, and the previous driver is preserved verbatim.
The exact-name query passes in 24.204 compiler seconds (5897.402 MiB job peak).
Its fourteen declarations use only the permitted standard axioms. There is
no remaining owned compiler process at this component checkpoint.
Each final source record must retain its actual internal
cap, measured peak and terminal result. Neither a running
compiler nor this repair document is proof acceptance.
