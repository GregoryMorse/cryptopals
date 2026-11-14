# Global state and original-input prices: R9.3

Checkpoint: 2026-11-14. **R9.3 is source-closed: 41 distinct endpoints
in four modules**, with a fresh full exact-name standard-axiom audit.
See the [source receipt](benchmarks/curve-state-input-bounds-source-checkpoint.json)
and [producer-to-consumer map](../outputs/research/mathematics/r93-producer-map.json).
Next is **R9.4**, both actual original-entry finite budgets. A6e.1/A6e.2,
the full curve-order acceptance and the whole 1–66 goal remain open.

## Original-input envelopes

Write `n=p.size`, `N=n+6`, `B=16384+16*n`, `W=1+N*B.size` and
`H=max(n,max(abs(a).size,abs(b).size))+4`. These are original field and
signed-coefficient functions. The retained R9.1 global cost formulas use
their independent `M=65536+16*n` envelope. Both bounds are proved for the
actual selected list; no runtime array or successful execution supplies
either one. The sharper state bounds need no extra comparison premise.

`CurveGlobalStateInputBounds` connects the actual collection/refinement
invariant to observation/cache/cross-check counts at most `N`, candidate
and cache widths at most `B.size`, retained cells at most `N*(B+3)+3`,
CRT product/candidate-count widths at most `W`, and pending cells at most
`N*(B+1)`. It bounds the actual cache-read fee. The final-state theorem
derives its invariant from the completed generated controller itself.
The manual root is eliminated using its exact value `p.sqrt`.

`CurveGlobalTransientInputBounds` adds the ordinary witness, pending-index
and refinement operands, both CRT groups, actual returned signed lists,
guarded CRT preparation and complete singleton matching preparation.
Pending `ell` fields are source indices, so their width uses `N.size`.
Signed representatives retain the modulus-one negative representative.
The actual accepted precheck proves the total returned list length is at
most the public limit. Rejected calls still pay ordering, partition and
precheck work; no list is imagined to have been built on rejection.
Internal point/table arithmetic retains its explicit canonical-coordinate
domain. The existing setup/table proofs pay the three scalar calls and
ordered full-point bucket construction, including copies and insertion.

## Complete schedule consumers

`CurveGlobalLeafInputPrices.sea_sum_bound` consumes the full R9.2b step
price at the actual generated auxiliaries and bounds their sum by `N`
times that price. Fresh exact refinement remains conditional on
`verifyObservations`: a verified observation is not charged a second
fresh exact residue. The unverified route pays the independent classical
factory/retry price at original signed height `H`. The classical sum
similarly consumes the complete two/odd residue interface, including
fresh constructors, both signs, failed parents and retained retry work.

`CurveGlobalControllerInputPrices.complete_controller_cost` bounds the
actual complete report's work plus retained work by
`controllerPrice(host,verified,p,a,b,limit,verification)`.
`controller_order_with_price` pairs that bound with the actual cardinality
and completion result. The classical pair is `complete_classical_cost`
and `classical_order_with_price`, using
`classicalPrice(host,elementary,oddOnly,p,declaredHeight)`.

These proofs reuse the checked R7 and R9.1 interleaving/refinement/tail
schedules and lifetime charges. They do not add an execution of every
auxiliary after an early return, duplicate once-only retained cache
growth, or count the last unused classical selector search as a residue.
The public upper bound can charge unused slots conservatively; the
actual schedule correspondence remains unchanged. All six global
families exported by R9.2b have named producers and complete consumers
in the mechanically checked map.

## Evidence and remaining boundary

| Module | Endpoints |
| --- | ---: |
| `CurveGlobalStateInputBounds` | 14 |
| `CurveGlobalLeafInputPrices` | 5 |
| `CurveGlobalControllerInputPrices` | 13 |
| `CurveGlobalTransientInputBounds` | 9 |
| **Full round** | **41** |

All four source checks have zero diagnostics at 3072 MiB after retained
exact-source 2048 MiB memory failures. Final source passes total
102.737 compiler seconds. The fresh 41-name query passed at 3072 MiB in
23.040 seconds after its retained 9.550-second 2048 MiB memory failure.
Literal names/order and standard axiom dependencies are checked. The
receipt pins 2,691 unchanged prerequisites, configuration, artifacts,
earlier receipts and the six delegated files. Development failures are
retained separately; active development time was not measured.

```text
python -X utf8 outputs/research/mathematics/checkpoint_state_inputs.py verify
```

No native code changed or protected source was imported/executed.
These are mathematical integer/list-cell and arithmetic costs, not a
physical allocator, Python/.NET runtime or CPU-time guarantee. Original
prime-field validity remains an explicit premise. R9.4 must join actual
admission, selector and core costs, state representability domains and
give general signed/canonical corollaries. R9.5 must audit that whole
substitution graph before A6e.1 closes. R10 owns supported complexity,
43 paper scopes, mathematical probability composition and errata; R11
owns the fresh combined mathematical publication.

The R9 cohort is 674 distinct endpoints in 66 modules across four
non-overlapping round audits, `90+136+407+41`. There is no fresh combined
674-name query. The published combined baseline stays 8,691.
Retire only R9.3's completed 1–3-hour allowance: **16 rounds / 11.75–25
provisional focused hours plus build waits** remain. Other allowances
are unchanged; reforecast from the complete formulas at R9.5.
