# Schoof and SEA original-entry source map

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

The [native counter capacity proof](benchmarks/curve-native-matching-counter59-proofs.json)
checks that **one** C# `TwoListMatches` call plus its following point-filter loop
fits `long` under the admitted `bits <= 33550335` and `budget <= Int32.MaxValue`
limits. Its candidate-count charges are each `int`-sized and there are at most
`bits` attempted points. `Count` can call `Resolve` repeatedly and adds each
call's work to the same diagnostic field. A whole-run overflow bound for that
accumulation is still open; the one-call theorem does not establish it.

The prime-field mathematical theorem applies after a genuine prime premise.
For `field >= 2^64`, its finite failure law assumes uniform independent raw
bytes. The host default constants are 80 rounds and 256 draws, which satisfy
the theorem's displayed 128-bit numerical allowance, but the OS entropy law
is not proved. The seven-base sub-`2^64` host screen is a separate fixed
algorithm; the scoped curve-order result does not certify every composite
input it might receive. The signed C# width limits remain explicit.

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

F23 still needs the final deduplicated build forecast and a frozen-source
reconciliation. It must keep the prime-field, source-law and native-counter
boundaries stated here; this map alone does not pass the gate.
