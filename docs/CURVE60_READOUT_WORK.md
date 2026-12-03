# Challenge 60: ordered mathematical completion

Challenge 59 is accepted in commit `44004f76`. Challenge 60 is pending.
This pass inspects and changes mathematical sources only. Challenges 47 and 48
remain open; native protocol sources and execution remain separate.

The official specification is https://cryptopals.com/sets/8/challenges/60.txt.
The accepted P27/P31 scope supplies the reduced integer/projective ladder,
curve/twist count identity, exact group geometry, complete signed CRT and
finite logarithm completion. Their general premises must be joined to actual
public inputs and observations; fixture checks alone cannot accept this row.

## F15-R1: actual reduced-coordinate information

Prove the zero/infinity identification explicitly. On an odd-period subgroup,
a point of finite coordinate u=0 would be nontrivial two-torsion, hence cannot
occur. The reduced encoding then identifies exactly a point and its negative.
Use this for both the base subgroup and the odd twist subgroups. Keep the
u=1 parity ladder, all exceptional inputs and the full 128-bit scalar domain.
F15-R1 and F15-R2 are checked in the partial [foundations receipt](TWIST60_FOUNDATIONS.md). The complete F15/challenge-60 disposition remains pending.

## F15-R2: computed orders, factors and source admissions

Run the general completed original Schoof/SEA counter on the main curve,
then derive the twist count from the proved paired count identity. Do not
misuse the challenge-59 label wrapper, which only enumerates its three
alternate curves. Produce the small-factor plan by the manual trial program;
use the seven published factors as proof conclusions, not runtime inputs.
The factor limit is 2^24. The remaining cofactor is 4*1571528514013.

The mathematical source predicate must use the manual quadratic-character
and reduced integer ladder programs. Start coordinate cursors independently
of successful witnesses. The existing seed-6 and seed-1000 certificates can
prove finite prefix bounds without becoming point inputs to the client.
Derive exact orders from actual projection and order screens. Charge rejected
coordinates and every counter admission/fallback branch.

## F15-R3: observed residues, all signs and complete recovery

The checked [readout composition](benchmarks/twist60-readout-composition-proofs.json)
bridge now proves the public finite
scan collects the true unsigned residues under explicit per-order separation,
and the seven-factor signed CRT list contains the true class modulo
37220200115549684379403037 among at most 128 branches. Its scan work is at
most 1,417,913 scan positions. The separation premise and the
whole candidate readout remain open.

Implement a public first-match scan taking observed tags, with no secret in
its program arguments. Derive unsigned residues using the actual ladder and
the R1 coordinate-fiber theorem. Enumerate all compatible signed CRT branches;
retain zero/coincident signs and the true branch. Extra combined-order
observations filter candidates rather than supplying a correct sign mask.

Compose both public root lifts with the actual bounded logarithm and complete
manual fallback. The public zero case must be derived, not assumed away.
Classify the u=1 parity observation from the actual two candidate tags, then
use the odd base-order parity theorem to select the exact scalar. No correct
residue, sign, quotient, successful walk or parity bit is a client input.
The raw CRT alternative can avoid relying on library sorting/deduplication;
any optimized alternative must retain the same complete mathematical route.

## F15-R4: full failure and finite work

Use explicit finite canonical-input KDF/MAC laws. Never assign a tiny random
collision probability to deterministic equal x-coordinates. Define the whole
wrong-or-absent event of the composed client, including classification,
source exhaustion, CRT rejection, branch caps and fallback. Derive <=2^-128
with all comparison and discarded-work terms. Bound every branch, even if
false tag matches prevent the usual two-candidate narrowing.

The whole mathematical result and its exact-name/standard-axiom audit now pass
under explicit finite KDF/MAC collision laws. The uniform-function model
discharges those laws; a fixed deterministic hash implementation does not
inherently satisfy them. Keep the published combined baseline unchanged until
the fresh combined release.

## Whole mathematical checkpoint and next action

`TwistWholeMath60.whole_math_result` now equates the all-outcomes work report
with the computed manual experiment. Its exact bad event includes every wrong
or absent scalar, and has count at most `2^-128` under the displayed finite
KDF/MAC pair laws. The finite uniform-function theorem discharges those laws
and retains the counted curve setup, 1,417,913 tag comparisons, 896 CRT steps,
128 branch filters, 16,384 dedup budget, 256 pair attempts, and bounded walk
and table probes for every sample. The exact-name audit passed Lean
4.35.0-rc3 at `-M 3072` with standard axioms only. See the
[whole-result receipt](benchmarks/twist60-whole-math-proofs.json).

The earlier [foundations receipt](benchmarks/twist60-foundations-math-proofs.json)
and [remaining-joins note](TWIST60_FOUNDATIONS.md#remaining-joins-in-execution-order)
record historical partial checkpoints. The deterministic Python/C# KDF/MAC
law, algorithmic host correspondence and release build remain to audit.
The next late mathematical result is 66; challenge 61 remains open on
practical input generation. Keep count-dependent program functions dynamic:
reference-count readout lemmas are proof normal forms, not runtime inputs.
