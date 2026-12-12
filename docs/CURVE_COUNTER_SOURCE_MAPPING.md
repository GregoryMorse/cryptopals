# Schoof and SEA original-entry source map

The [current comparison](benchmarks/curve-scope-snapshot.json) matches 2,924 distinct file pins, including 2,748 Lean files, and 408 recorded proof names. It independently recounts seven small curves. For the larger 31-bit example it compares the recorded order and trace only. The [paper comparison](benchmarks/paper-source-updates.json) covers the separate 26-clause, 423-name curve scope. Counts from these overlapping inventories must not be added.

The [query check](benchmarks/sea-axiom-query-coverage.json) verifies the new Atkin and Elkies definition queries and the primed SEA theorem name. The snapshot pins the archived parser and its current replacement independently. It checks both historical import-only audits and requires that their only changes are the six specified axiom queries. One of those two audit files appears in the historical curve pins.

Run `python scripts/check_curve_scope_snapshot.py verify` after the tracked-source forecast. The supported prime-field and shared-source assumptions still apply. The snapshot does not rerun every host or certify a physical source. Repeat this comparison on the final accepted checkout.

This review maps the current Python and C# entry order and counters to the
checked Lean models. It is an algorithmic source review, not a proof of either
language's interpreter semantics or of physical random bytes. The paired
[host receipts](benchmarks/schoof-host-routes.json) and
[SEA edge receipt](benchmarks/sea-certified-default-edge-check.json) supply
finite computational checks on the same host source versions.

| Route | Current Python/C# order | Lean model and proved boundary |
| --- | --- | --- |
| Classical Schoof field entry | `_count_points_with_residues` and `CountWithResidues` reject `field < 5`; otherwise they run the field predicate, then compute the signed discriminant, then build the auxiliary-prime prefix. A rejected or exhausted field screen never reaches the discriminant. | `SchoofClassicalAdmissionWork.compute`, `primality_calls`, `discriminant_calls`, `sampling_rejected`, and `complete_cost` model this order. `SchoofOriginalGeneratedEntry` joins an accepted entry to the complete counted core. |
| SEA field entry | `count_points_sea` and `SeaPointCount.Count` reject `field < 5` or zero discriminant first, then call the **manual** field predicate once, then form the default `bits²` or supplied matching budget and reject a negative value. | `SEAObservationCurveEntry.accepted_iff` and `SEAObservationEntryWork.compute`, `accepted_iff`, `calls_exactly_once`, `rejected_curve`, and `complete_cost` model this different source order. The order is deliberately distinct from classical Schoof. |
| Field predicate | Both languages use the seven fixed Miller–Rabin bases below `2^64`. At larger fields they use 80 default rounds, with a bounded 256-draw rejection sampler for each base. Python uses `SecureEntropy`; C# uses `SecureEntropy`/`RandomNumberGenerator`. | `SEAEntryPrimalityWork` models the screen and all sampler-abort outcomes. `CurveEntrySharedStreamContract` proves the paired order/work failure bound on a supplied **prime** field under uniform finite byte-stream premises. A Boolean screen result alone is never used as a proof that a composite is prime. Physical source uniformity and fixed-base soundness for every sub-`2^64` composite are outside this source review. |
| C# representability | Both C# entries convert field bit length to `int`; SEA then computes default `bits²` in checked arithmetic. Auxiliary selector values also have signed 32-bit limits. Python has unbounded integers at these entry points. | `CurveCounterEntryDomains.Supported`, `default_matching_fits`, `selector_and_root_fit`, and `accepted_matching_domain` retain the C# width and matching restrictions. No theorem silently extends the native C# route beyond them. |
| SEA default completion | With `verify_observations=true`, every selected SEA observation is checked with exact Schoof residue work. The point-matching shortcut is disabled; the full selected prefix and pending Atkin restrictions are completed exactly. | The original checked SEA controller charges observation, fallback, matching and retained-state work. The [paired family receipt](benchmarks/curve-entry-paired-complexity-family-proofs.json) proves the canonical default `O(n^58)` and joint `2^-128` bound on its displayed prime-field and source-law domain. It does not import the paper's faster conditional exponent. |
| SEA fast comparison route | With `verify_observations=false`, up to `min(field,bits)` point x-coordinates are tried only if the matching budget is positive. Matching can stop at its budget; ambiguous or incomplete matches trigger exact Schoof refinements, not an accepted guess. | The original SEA program and cost model include bounded matching and fallback. The host `point_attempts` counts attempted x-coordinates, `matching_work` counts only two-list and later candidate-filter operations, `schoof_cross_checks` counts default observation checks, and `schoof_refinements` counts pending exact restrictions. None of these native fields equals Lean's **full** `work + retained` charge by definition. |
| Returned order | Schoof reports `field + 1 - trace` after signed CRT/Hasse checks. SEA also checks Hasse and all retained restrictions before returning that order. | The accepted original-entry results equal the exact curve-point cardinality on the prime-field domain. The [paired original receipt](benchmarks/curve-counter-paired-original-complexity-proofs.json) composes both exact orders and full charges. |

The host `matching_work` and `point_attempts` fields are diagnostic counters.
They cannot be substituted into a Lean theorem about total charged work. The
fresh [paired host checks](benchmarks/schoof-host-routes.json) and
[SEA checks](benchmarks/sea-host-routes.json) compare orders, traces and
reported route metadata on selected curves; they do not prove an equality for
every admitted host execution.

### Cumulative matching work

The [one-call bound](benchmarks/curve-native-matching-counter59-proofs.json)
covers one two-list match and its later point filters. The
[whole-run proof](benchmarks/sea-cumulative-matching59-proofs.json) covers all
generated calls on an admitted prime-field configuration under the shared
width and budget limits. Write P for the number of prepared points and Q for
the matching limit. Each call costs at most P Q in this diagnostic.

1. Collection stops at the first sufficient modulus. All earlier prefixes cost
   zero, leaving at most one charge of P Q.
2. During refinement let V be the product of candidate counts. Singleton
   factors leave V unchanged. A positive charge requires the partition check
   L + 2R <= Q, with V = L R. Hence V < 2^62 for Q <= 2^31 - 1.
3. Replacing an ambiguous slot by a singleton at least halves the product.
   The capped bit length min(bitLength(V), 63) pays for all charged refinement
   steps including an unsuccessful last attempt. Earlier steps with an oversized
   product incur no matching charge.
4. The refinement report already includes collection. The final certified pass
   adds zero. Thus total matching work is at most 64 P Q. With P <= 33,550,335
   the maximum from these bounds is 4,611,122,928,887,791,680, below 2^63.
   Every prefix of nonnegative increments fits as well. Verified mode charges zero.

Run `python scripts/check_sea_matching_capacity.py` to compare 144 C# and 288
Python cases. On the curve y^2 = x^3 + x + 1 over F_97, budget eight permits
eight charges on the first attempt and five more after one refinement. Both
hosts report 13 and the independently enumerated order 97. This example tests
accumulation beyond a single call's budget. The general proof applies to the
source-shaped Lean controller. Runtime semantics and full cost accounting
remain separate checks.

## Simultaneous reliability on a fixed field

The [paired theorem](benchmarks/curve-paired-admission59-proofs.json) starts
with a genuine prime p and the width restrictions in
`CurveEntryPairedContract.Input`. Both reports must return the exact order
and their combined work must fit the declared budget. At 80 rounds and
256 draws per round, the `2^-128` requirement for this event holds exactly
when all three input conditions hold.

1. The characteristic is at least five.
2. The signed discriminant expression 4a^3 + 27b^2 is nonzero modulo p.
3. A supplied matching budget is nonnegative. The default is a square.

These conditions follow from a successful SEA entry. They also imply both
original curve guards. If any condition fails, every tape fails the paired
result. If all hold and p is below 2^64, every tape succeeds. For larger
primes, success depends only on whether each required draw returned in time.

For a fixed field p >= 5 the curve with a = 1 and b = 0 provides a valid
witness. On the **same tape** all admissible configurations succeed exactly
when this witness succeeds. The model covers both separate uniform tables
and a uniform stream whose second call begins at the actual stopped length
of the first. In both cases the joint failure fraction is at most
`2^-248`, since 80 <= 2^7 and 248 + 1 + 7 = 256. Comparing settings
on different fresh tapes requires separate probability accounting.

`python scripts/check_curve_paired_tape.py` drives both host field screens
with 17 controlled binary tapes. The two classical modes and the manual SEA
screen account for 68 decisions per language. The check compares outcomes
and offsets after each call, including exact boundary words, success on draw
256 and sampler exhaustion. A separate second invocation after an exhausted
first call tests its starting offset. No assertion is made that an application
continues after an exception.

The OS byte law is assumed. The finite theorem supplies no false-positive
guarantee on arbitrary composite inputs and does not model native allocation
or language runtime failures. The [full SEA rerun](benchmarks/sea-host-routes.json)
covered 18 cases per host and preserved all previous orders and control
metadata.

## Current source SHA-256 (worktree bytes)

| File | SHA-256 |
| --- | --- |
| `Python/Set8/schoof.py` | `80f81b4bb5ee95c67a1a48cbe5364ccd9c739bd044bec542aaed698c5c2d1861` |
| `Python/Set8/sea.py` | `dc40385f9870b740ee08df7b8866f4bcd1e856c9fd82a60e99901e5da30cde5d` |
| `Python/Set5/arithmetic.py` | `0a90ada86985aa029f6bc93411fae272bd6d706f94d59d08212701a865b4535d` |
| `Python/reliability.py` | `134ea1de9089aa4289ec14f8e9373f4123bf97c5723f6d5a141ca97742cb36f5` |
| `CSharp/Set8/Schoof.cs` | `4e922dcb65f8d910730f6cc4978c68d038741a73e05c230ed44c5f5c9e0dc00d` |
| `CSharp/Set8/SeaPointCount.cs` | `8c9adb52729a729aa7550768ad6b88c55ae04de6f366a9710a154c1e318e1062` |
| `CSharp/Set5/Arithmetic.cs` | `2a0acc0809e1c29b00e11db9bc67100a9fd830b93b198966cbf58e772db7ec88` |
| `CSharp/Shared/Reliability.cs` | `f3c19565a8c4493a54707d0c4461796a712e03bbab41e2f6d4de080fe9e78b64` |
| `lean/SchoofClassicalAdmissionWork.lean` | `abcf04ee62863d68f3c355c2ea9c10d7843fcdc7e24efa4a24a97ca37ca465db` |
| `lean/SEAObservationEntryWork.lean` | `28cabef40a51ffa4f1514e10e8b7f193507f3eb7d8caf575a2746b43b13b5af2` |
| `lean/CurveEntrySharedStreamContract.lean` | `8f8415c21e542c6bee93830203e33a41b71768fcd98bf455ceed879f41a908cf` |

The [provisional forecast](PROOF_COVERAGE.md#tracked-lean-inventory) deduplicates all tracked modules. F23 still requires reconciliation of the supported entries, edge checks, source assumptions and counter semantics against the frozen bytes, followed by a final forecast.