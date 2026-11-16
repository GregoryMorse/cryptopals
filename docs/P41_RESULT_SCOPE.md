# P41 result scope: arithmetic, signed recovery and whole failure

The [P40/P40a/P41 receipt](benchmarks/paper-scope-p40-p41.json) accepts
R10.4d.2. P41 has **15 result bundles, 1,691 distinct exact declarations
and a 662-source closure**. The result map reuses exact accepted source,
literal-name and standard-axiom evidence; it does not claim a fresh combined
build or change the published baseline of 8,691. P40/P40a's eleven bundles
and 387 names remain unchanged.

The primary source is Devlin and Valsorda's
[PARIS256 white paper](https://i.blackhat.com/us-18/Wed-August-8/us-18-Valsorda-Squeezing-A-Key-Through-A-Carry-Bit-wp.pdf).
The current text review covers all nine pages and reuses the earlier pinned
visual review. The paper's internal arithmetic, signed recovery and
postchecking are the relevant subset. Protocol deployment and measured CPU
performance are context, not additional arithmetic theorems.

| Bundle | Checked mathematical result | Essential qualification |
| --- | --- | --- |
| P41-01 | P-256 field/order primality, exact generator order and full-public scalar uniqueness | Canonical scalar and represented group domains remain explicit. |
| P41-02 | Four-word faulty selector, exact trigger interval and symbolic uniform-pair count | Independent uniform canonical primitive operands; no point-density implication. |
| P41-03 | Complete literal subtraction/addition/negation/halving/inline raw-word contracts | Borrow/carry, range and canonical-input guards are retained. |
| P41-04 | Manual Montgomery multiplication/squaring/decode source and register refinements | Finite bounded input/register domains; no library/compiler reliance. |
| P41-05 | Complete actual raw point formulas and branch-sensitive group interpretation | Raw return is separate from the computed field/geometric check. |
| P41-06 | Complete table, signed selector, window extraction, scalar API and public reduction | All bounded raw inputs; group correctness additionally needs the computed check. |
| P41-07 | Noncanonical residue propagation and fixed call-870 arithmetic witness | Runtime call number/order and transport remain replay provenance. |
| P41-08 | Artificial binary oracle traces, clear exclusion and final bit readout | This is the separately permitted artificial model. |
| P41-09 | Actual partial/empty-prefix completion with manual first-insert and masked tables | Configured totality is for encoded 32-bit secrets; larger intervals retain the suffix guard. |
| P41-10 | Complete signed source paths, both signs/zero runs and minimum prefix completions | All canonical P-256 scalars; no unknown-suffix enumeration. |
| P41-11 | Actual vulnerable full/x outcomes, known-log manual comparisons and conservative replies | A flag or changed intermediate residue is not an observable-error certificate. |
| P41-12 | Finite signed candidate controller, full report refinement and independent readout | No wrong key for arbitrary observations; completion has its explicit data event. |
| P41-13 | Bounded one-proposal source, full/proper-prefix coverage and finite storage domains | Completed words are handled by public readout; representatives do not prove population laws. |
| P41-14 | Whole wrong-or-none event, adaptive counting and exact integer failure allocations | At most `2^-128` under visible adaptive per-call laws. |
| P41-15 | Actual reached-branch work, manual/reference pricing and concrete entry composition | Weighted complete arithmetic kernels, not CPU cycles, ABI or whole-runtime heap work. |

Each bundle records the exact declaration block, source/line/hash, original
checking receipt, axiom dependencies, primary location, quantified domain,
law, cost model and remaining interpretation boundary. The source closure
includes every ordinary and public local import and excludes all six
delegated drafts.

## F1-F5 acceptance

F1 is the exact 1,691-name inventory with every name backed by accepted
source and axiom evidence. This supersedes the earlier rough family count.
The 1,074 P-256 names selected from the combined baseline and all 617 names
from the five additional components are mapped exactly once.

F2 is bundles 01-07. The vulnerable API returns an actual bounded result
on every admitted raw input. Its group-correctness theorem requires the
computed geometric checks; it is not restricted by assuming the vulnerable
output was correct. The actual normalization/comparison subsequently
computes the full/x result even when those checks fail.

F3 is bundles 08 and 10-12. Binary coefficient traces and historical signed
five-bit recovery are separate checked routes. The signed controller starts
with no learned prefix, derives true-candidate inclusion from the actual
source word, preserves zero and boundary constraints, and resolves only
through valid data or the independent full-public verifier.

F4 is bundles 09, 12 and 13. The artificial model's partial and empty scan
has a proved total configured fallback; it does not take a successful scan
as an input. The historical signed route has an actual finite source and
controller, all canonical scalar/source-prefix cases, explicit rejection and
no-answer branches, and conditional completion rather than a supplied
singleton. The fixed 32-bit witness transcript is not used as a general proof.

F5 is bundles 02, 14 and 15. No incorrect canonical key can be returned with
the independent full-public verifier, even for arbitrary observations. Under
the adaptive `AlongLaw`, `m=140*B`, `1 <= B <= 2^32` and false-exclusion
mass at most `2^-175`, the complete wrong-or-none probability is at most
`2^-128`. It includes true-label loss, unresolved/exhausted scans, unavailable
attempts and no answer. Exact retention has a separate `m=139*B` allocation.

The complete work retains 52 stages, `52*m` attempts, 1717 public tests,
3432 comparisons per bounded proposal and the separately proved raw/manual
kernel counts. Every invalid seed consumes an attempt. The logical payload
bound is 737 bits per controller frame, with fixed scratch, streams, runtime
headers and stack allocation excluded; minimum arithmetic is bounded by
`2^521` in absolute value on the actual prefix/label/index domain.

## Probability, errata and handoff

The physical adaptive population law remains an explicit hypothesis. It is
not derived from the paper's practical averages or the independent uniform
primitive-pair rate. The latter has the exact correction
`D/p - D*(D-1)/(2*p*p)`, where `D=2^256-p`; this is a precision clarification
of that named model, consistent with the approximate published scale.
No new paper erratum is confirmed.

The earlier `+16` omission and inclusion of completed scalar words were
defects in an unaccepted repository producer draft. C1-C3 repaired both
before the complete R3 acceptance; they are not attributed to the paper.

The separate host handoff must establish that actual Python/C#/historical
calls realize these raw arithmetic programs, chosen full/x observation and
external streams, and that the declared quantitative laws apply to the
physical producer. Larger artificial-model secret intervals retain the
remaining-suffix/capacity requirement. No field, signed-prefix, controller,
finite-budget or arithmetic-work proof is moved into that handoff.

Verify without native challenge execution:

```text
python -X utf8 outputs/research/mathematics/checkpoint_p41_paper_scope.py verify
```

Next: R10.4d.3, the exact six-paper union. The whole 1-66 goal and final
fresh combined publication remain open.
