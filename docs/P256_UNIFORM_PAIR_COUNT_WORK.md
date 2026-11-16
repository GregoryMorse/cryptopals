# Exact uniform primitive-operand counting for P41

**P41-C1 is accepted** inside R10.4d.2/P3. The
[exact receipt](benchmarks/p256-uniform-pair-proofs.json) checks **17 new
Lean declarations** in one source module and a fresh standard-axiom query.
The P41 scope, containing work unit and whole goal remain open.

## Symbolic count and complete sample event

For every natural size N and width D with D <= N, including both zero and
full width, the actual finite sum has the exact identity:

```text
C(N,D) = sum(b=0..N-1) min(D, N-b)
2*C(N,D) + D*D = 2*N*D + D.
```

`initial_indicator_sum` and `count_step` prove the exact increment before
`count_identity` derives this formula by induction on D. No field elements
are enumerated by the proof computation. `uniform_count_eq` connects it
to the existing literal sum of `triggeringAs` cardinalities. `event_mem`
identifies every admitted canonical operand pair with the raw trigger
predicate; `event_card` gives the exact event count. `total_pairs` supplies
the p*p sample-space size.

The concrete closed count is

```text
C = p*D - D*(D-1)/2, where D = 2^256-p.
```

`certified_count_identity` checks this small integer expression against the
same identity, and `count_unique` / `uniform_count_certified` prove it equals
the complete finite sum. This evaluates arithmetic on numbers of a few
hundred bits, not p operands or p*p pairs.

## Exact probability under the named model

For independent uniform canonical primitive operands, finite-uniform
probability is the proved event cardinality divided by p*p. The general
rational identity and its concrete specialization give

```text
Pr[raw primitive trigger] = D/p - D*(D-1)/(2*p*p).
2^-33 < Pr[raw primitive trigger] < 2^-32.
```

The source also proves C < p*D strictly. Thus the displayed D/p rate in the
paper needs the small boundary correction under this precise joint model.
Its approximate 2^-32 scale is consistent with the rigorous bracket.
This is a model-specific precision clarification; no universal paper
erratum is asserted for an unspecified operand distribution.

These are primitive raw subtraction events. The source does not supply a
law for operands reached inside scalar/point operations, a search-density
hazard, observable faulty responses or complete recovery probability.
The paper's estimated useful-point yield and benchmark remain separate.
A primitive trigger can preserve field residue while violating canonical
representation, so it is not automatically an observable recovery event.

## Verification and resources

The final source has zero diagnostics on Lean 4.35.0-rc3. All seventeen
literal names pass the fresh standard-axiom audit. Final compiler times
are 13.438 seconds for source and 10.654 seconds for the query. Lean uses
-M2048. The first 2048 MiB OS job reached its cap during import and failed;
its exact source/log/resource evidence is retained. The final source and
contained-import query use a justified 3072 MiB OS envelope, with a maximum
measured job commitment of 2280.578 MiB (about 2.23 GiB). No extra compiler
ran concurrently, and no native fault/protocol runner was executed.

The primary PDF hash, inspected pages, findings and removed temporary
PDF/text/render hashes are retained in the primary review. Those ten
owned temporary review files were removed. No final evidence link depends
on them. The initial 0.25-0.5-hour reserve is retired after all three count,
concrete-specialization and rational/source-audit packets passed.

Continue R10.4d.2/P3's remaining P41 arithmetic, negative-observation,
prefix/readout and conditional-law scope. The result here supplies the
exact primitive count, with every actual point/recovery-law boundary kept
visible.

```text
python -X utf8 outputs/research/mathematics/checkpoint_p41_uniform_pairs.py verify
```
