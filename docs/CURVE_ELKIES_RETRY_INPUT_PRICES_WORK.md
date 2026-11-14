# Complete point, signed-scan and initialized-retry prices

Checkpoint: 2026-11-14. **32 endpoints in three modules pass**, including
a fresh full exact-name standard-axiom query. See the
[receipt](benchmarks/curve-elkies-retry-prices-source-checkpoint.json).
This closes the complete initialized Elkies retry-price component of
**R9.2b, which remains open** in the [execution plan](PURE_MATH_ROUNDS.md).

## Complete source point and signed-scan work

The point-price table instantiates every actual register operation:
pair addition/subtraction/product, literal integer scale, cubic read and
copy. Its general list comparison is used with the source's fixed point
blocks. C#'s distinct/double choice and Python's repeated front/base work
are preserved, together with full equality blocks. Neither a favorable
point branch nor a supplied primitive fee is needed.

The signed kernel scan prices every Horner row, raw coefficient scale,
counter/append operation, positive comparison, constructed opposite and
negative comparison. Continued point additions and the separate retained
seed/image execution are paid. Match-list and counter capacities follow
the source's complete loop envelopes rather than an observed history.

`queries_bound` proves the source query count is at most `14*level` from
`ell<=level`. It supplies the previously internal unit-cache call cap.
The coefficient-bit and low-array degree premises remain source producer
interfaces; the actual constructor supplies them in the next wrapper join.

## Existing finite cap and complete recursive sum

For original field `p`, signed `a,b` and a level envelope `L`, put

`H=max(p.size,max(a.natAbs.size,b.natAbs.size))+1`, `W=max(4,L+1)`.

`CurveElkiesRetryInputPrices.initializedPrice(p,a,b,L)` is a complete
static formula for the initialized retry. It pays original modulus
construction and initialization once, followed by `(4*L-1)` times the
uniform complete parent price and the source administration. The parent
price includes the retained scan, all bounded unit-cache queries, the
full split envelope, both constructor slots and eager agreement work.

The actual existing degree/host maximum is bounded by its proved source
templates; no new maximum over executions is introduced. The complete
cost theorem bounds **executed work plus retained state**, on the original
prime-field, level/positive-low and reached gcd-screen domain. It does
not assume a successful eigenvalue, membership answer or split transcript.
All failed/rejected/discarded work remains in the bound. The public
formula contains no low array, measured height/history, selected child or
caller-supplied fee.

## Evidence

| Module | Endpoints | Checked consumer |
| --- | ---: | --- |
| `CurvePointInputPrices` | 11 | Actual arithmetic table/list blocks, double, both host additions and full point equality. |
| `CurveElkiesScanInputPrices` | 14 | Complete kernel Horner and both-sign scan, source list/counter envelopes, retained image and derived query cap. |
| `CurveElkiesRetryInputPrices` | 7 | Complete visits/parents, actual finite cap, original initialized budget and work-plus-retained theorem. |
| **Total** | **32** | Complete initialized retry-price component; outer checked wrapper and whole R9.2b remain open. |

Lean 4.35.0-rc3 source checks have zero diagnostics. All 32 endpoints
passed at 3072 MiB after their retained exact-hash 2048 MiB memory
failures. Passing source checks total 57.515 compiler seconds. The fresh
full 32-name query passed at 3072 MiB in 17.235 seconds after its retained
84.557-second 2048 MiB memory failure. Development checks and their
separate exact-source memory evidence are retained. The receipt pins
1,888 prerequisite sources reused by hash and its prior receipt chain.
All six delegated files remain unchanged and unexecuted.

```text
python -X utf8 outputs/research/mathematics/checkpoint_elkies_retry_inputs.py verify
```

No native code changed. Earlier native/allocation results retain their
explicit domains. Component checks are not R11's fresh combined build;
the published baseline stays 8,691. Continue R9.2b with the outer gcd/
Bézout/membership/trace-finish input joins, remaining Atkin/exact/classical
residue costs and full per-auxiliary composition. Global retained state
remains R9.3; A6e.1/A6e.2 and the complete 1–66 goal stay open.
