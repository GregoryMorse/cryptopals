# SEA CRT preparation: R4 work in progress

R3 is source-closed. R4 is the next complete mathematical exit in
[the execution plan](PURE_MATH_ROUNDS.md#r4--balanced-crt-and-candidate-construction).
Its five packets cover actual singleton CRT, stable balanced partition,
complete combination/signed lists, all-outcome arithmetic price and final
source/axiom/hash evidence. R4 is not yet closed.

## Current source work

- `SEACrtStepWork` computes the actual manual composite inverse and the
  signed CRT arithmetic, proves source-value/host agreement and canonical
  output, and bounds every raw temporary and attempted operation. The
  caller constructs the period before inversion, so that product must be
  paid even when inversion aborts. The source check is being repeated
  after making that rejected-prefix fee explicit.
- `SEACrtSingletonWork` executes the actual one-pass singleton/restriction
  split, preserving source order and charging previous work on abort. Its
  source check passed at 2048 MiB; it is being rechecked after the strengthened
  step interface. The returned state agrees with the existing manual CRT
  fold on the derived prime-prefix domain.
- `SEACrtOrderingWork` passes source checks at 2048 MiB with zero diagnostics.
  Manual descending insertion preserves the complete permutation, exact
  length and every original equal-key subsequence. Its price includes
  iterator administration, comparisons and worst-case insertion copies.
  This is source-checked progress, not a completed R4.2/round audit.

Python `sea_ordering.order_restrictions` and C# `SeaObservationOrdering.Order`
provide a manual stable ordering beside the efficient host reference.
The point-count entries expose an optional `manual_ordering`/`manualOrdering`
flag, defaulting to the existing efficient route. Native route comparisons
and the final R4 receipt remain pending. No delegated challenge 57 source
is edited or included in the isolated mathematics build.

## Exact remaining work

1. Complete the R4.1 rejected-prefix/source checks and retain the exact
   standard-axiom evidence at the round gate. Composite coprimality is
   derived from distinct selected primes or its precise selector contract,
   not supplied inverse witnesses. R3's arbitrary typed lists are not
   automatically distinct.
2. Compose the priced stable order with the actual balanced append/count
   loop and its tie rule. Derive complete partition, counts and inverse
   domains from the computed groups; test both native ordering routes.
3. Price the actual one-inverse-per-observation Cartesian construction,
   including empty arrays, aborted inversions and every prefix allocation.
   Prove complete output membership/length and both signed representatives.
   A small final Cartesian length does not bound earlier prefixes when a
   later candidate list is empty. Use exact original prefix counts generally;
   derive tighter limits from R3's proved nonempty candidate domain.
4. Compose original-input preparation costs and source precheck rejection;
   no successful transcript, ideal partition or cheap inverse callback.
5. Run the full source/name/standard-axiom/hash audit, save a self-contained
   receipt and commit the complete R4 exit. R5-R11 and the published combined
   8,691-endpoint baseline remain unchanged meanwhile.
