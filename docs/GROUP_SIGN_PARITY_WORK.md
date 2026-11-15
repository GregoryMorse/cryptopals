# P31 repair: universal separation of the base-scalar signs

Status: **S1-S3 source/name checked**, inside **R10.4c.1/C1.D4**.

The existing published-secret theorem is correct, with its classified twist
observation premise. It cannot justify the same conclusion for every scalar.
For the published odd base order `q` and combined odd probe order `R`, let
`x=(q-R)/2` and `y=q-x`. Both are positive and below `q`; they are different,
are base-coordinate opposites, and satisfy `x mod R = y mod R`. In numbers:

```text
q = 29246302889428143187362802287225875743
R = 37220200115549684379403037
x = 14623151444695461493623626301423236353
y = 14623151444732681693739175985802639390
y-x = R
```

Thus no function of only those two mathematical observations can identify
every canonical scalar. This is a limitation of that observation set, not
an error in the paper's CRT-on-squares route or a failure of the existing
domain-qualified theorem. Any total probability guarantee must address it.

Repair packages, in order:

1. **S1, ambiguity and arithmetic separation.** Prove the general and exact
   published ambiguous pair, and that `x` and `q-x` have opposite parity for
   odd `q` and `0<x<q`. Prove a parity-observed sign-class selector is exact.
2. **S2, actual ladder parity.** For the existing x-only formulas at input
   `u=1`, prove every full-width scalar returns its parity. Use an invariant
   of nonzero axis and diagonal projective pairs, covering zero, infinity,
   wraparound and every bit. Relate the field program to the existing manual
   integer program; do not substitute a four-value fixture for induction.
3. **S3, complete mathematical composition.** Compose the actual parity
   coordinate observation with the already proved complete sign-class
   candidate program. Prove universal exact release and an empty wrong-or-no
   result event on the actual observation/domain premises. Record the one
   additional observation in the separate native/oracle handoff; no native
   protocol code is part of this repair.

For the published coefficient, `4 != 0` and `A+2 != 0`, so the parity ladder
is nondegenerate. No random-separation hypothesis or new population theorem
is needed. The coordinate's connection to any tag/oracle is a distinct
interpretation obligation and must remain explicit.

## Checked result and exact boundary

Four new modules and a fresh literal 31-name standard-axiom query pass:

| Module | Exact names | Result |
| --- | ---: | --- |
| `CrossOrderSignSeparation` | 5 | General odd-order ambiguity, its exact published pair, parity separation and computed sign selection. |
| `UnitCoordinateLadderParity` | 11 | Axis/diagonal invariants for every bit, nonzero projective states, exact field decoding and the manual integer ladder parity theorem. |
| `CompleteSignParity` | 10 | Computed candidate completion, exact parity selection, tagged infinity/zero return, actual public-coordinate encodability, published parameter specialization, unchanged pair count and the empty whole bad event. |
| `SignParityBudget` | 5 | Two-value classification soundness/completeness, no rejection on valid observations, bad-event containment in a candidate-observation collision, and the revised tag-budget arithmetic. |

The actual source uses no secret exponent as input. Its mathematical inputs
are public curve/base parameters, optional public coordinate, computed residue
candidates, optional fast proposals and the extra observed coordinate. The
completion theorem covers every canonical scalar of the odd-order subgroup,
including zero. Its whole bad event includes wrong results and no result.
Every point has an optional coordinate encoding; the infinity branch supplies
zero, so the universal observation premise is realizable at zero too.

The concrete parity specialization proves
`manualLadder(p,534,1,scalar,128) = scalar mod 2` throughout the published
canonical scalar range. Its primality, coefficient regularity and bit-width
conditions are discharged. This is a full bit-fold proof, not four sample
scalars. Only actual observation meaning, residue coverage and the existing
base-order/stride domains remain as explicit parent premises.

The direct-coordinate source has an empty failure event on that domain.
For a tag-only adapter, classification never returns none when the actual
observation is one of the two candidate tags. Any error lies in equality of
those tags. Conservatively retaining all 1,418,036 earlier rival comparisons
and adding two yields the kernel-checked inequality
`1,418,038 * 2^128 <= 2^256`. This is the total union-budget arithmetic under
the explicit 256-bit wrong-tag law. It does not prove that law for HMAC.

The [component receipt](benchmarks/sign-parity-proofs.json) pins all sources,
queries, retained drafts and memory records. The small arithmetic/classifier
sources pass with a 2048 MiB OS cap. Geometry/composition checks use 6144 MiB
after the retained 4096 MiB import failure; their actual peaks are about
4.2 GiB. Lean's internal cap stays 2048 MiB. No native source was edited or
executed. The earlier passing finite-coordinate domain draft and its zero
observation problem are retained explicitly; the final source fixes it.

```text
python -X utf8 outputs/research/mathematics/checkpoint_sign_parity.py verify
```

## Separate native/oracle handoff

| Obligation | Reusable mathematics | Required evidence |
| --- | --- | --- |
| Supply one additional `u=1` coordinate observation, or decode its two candidate tags. | `integer_ladder_parity`, `published_integer_observation`, `classify_correct`, `classify_ne_none`. | The actual adapter uses that input and data; supplied parity agrees with the observation. |
| Preserve the public-coordinate representation, including infinity. | `coordinate_none_iff`, `encoded_coordinate_exists`, `public_complete_from_integer_observation`. | Prove/use the specific published zero-encoding convention; do not erase a general finite x=0 into infinity. |
| Compose every comparison and the whole tag law. | `bad_event_subset_collision`, `conditional_total_tag_budget`, `whole_failure_event_empty`. | Count the actual adapter comparisons and retain the explicit wrong-tag law; propagate any inconsistent observation as part of the complete parent event. |

The four-paper scope accepts this mathematical repair, not an unedited
native adapter or an unconditional cipher-distribution theorem. Full source
integration and parent recovery remain visible in the delegated ledger.

Additional low-confidence focused allowance: **0.5-1.5 hours plus build
waits**. The open unit becomes 2.25-5.25 hours; R10.4c becomes 3-7.5 hours;
the remaining queue becomes **7.5-16.5 hours**. Counts remain nine acceptance
rounds and 28 pending units. Retire reserves only when the full unit passes.
Use one compiler and immutable live sources/imports, Lean 4.35.0-rc3 and
documented OS-cap exceptions. Scope acceptance must include S1-S3.
