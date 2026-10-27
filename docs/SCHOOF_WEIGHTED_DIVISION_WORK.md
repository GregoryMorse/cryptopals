# Complete division-polynomial memo arithmetic

A6d.1c.2b closes **85 mathematical endpoints** in 17 source modules.
The combined audit passes **5,710 exact endpoints** across **2,223 local
source/audit modules**, with **2,230 main source pins** current.
Together with the preceding 85 scheduling/value-bound and 94 local-arithmetic
endpoints, this closes the division-polynomial preparation part of A6d.1.
The complete curve-counter cost composition (A6d.2) and field-bit parameter
bounds (A6e) remain open.

The proof concerns deterministic arithmetic. It adds no cryptographic
distribution premise, recovery argument or protocol implementation.

## Exact proof map

| Source module | Endpoints | Mathematical exit |
| --- | ---: | --- |
| [SchoofMemoCacheQuery](../lean/SchoofMemoCacheQuery.lean) | 8 | A value-returning linear lookup agrees with the existing cache semantics and comparison cost. Unique keys, bounded key sizes and valid cached values survive every fresh insertion. |
| [SchoofWeightedMemo](../lean/SchoofWeightedMemo.lean) | 5 | A generated-value evaluator retains separate arithmetic/cache reports. Erasure equals the existing manual evaluator for every fuel and cache; hits bypass assembly and failed evaluator prefixes retain reached work. |
| [SchoofWeightedMemoArithmetic](../lean/SchoofWeightedMemoArithmetic.lean) | 3 | The result and cache schedule are correct. Arithmetic is bounded by actual misses times the derived local budget, then by the logarithmic halving-band bound. |
| [SchoofWeightedMemoCache](../lean/SchoofWeightedMemoCache.lean) | 2 | Derive valid, unique, size-bounded cache state at every child and parent prefix. Charge every reached linear scan, insertion and the optional second hit retrieval. |
| [SchoofWeightedMemoBounds](../lean/SchoofWeightedMemoBounds.lean) | 4 | Complete per-call and retained-session work over the supplied index list, including repeated indices and initially retained entries. |
| [SchoofDivisionIndexWork](../lean/SchoofDivisionIndexWork.lean) | 5 | Natural dependency indices equal the literal signed child expressions. Bound halving, tests, repeated child expressions and conservative index/control administration. |
| [SchoofDivisionMemoAssemblyWork](../lean/SchoofDivisionMemoAssemblyWork.lean) | 2 | Discharge all local weighted-work premises from proved child degree/height bounds for both actual recurrences. |
| [SchoofDivisionPublicGuard](../lean/SchoofDivisionPublicGuard.lean) | 8 | Signed sign/parity/field checks, literal short-circuit order and complete rejection costs. Accepted signed inputs have the required positive odd natural index. |
| [SchoofDivisionWeightedMemo](../lean/SchoofDivisionWeightedMemo.lean) | 8 | Both generated-value recurrences have exact erasure and complete work bounds. Derive the explicit seeds and prepared fourth power instead of assuming successful preparation. |
| [SchoofDivisionWeightedProjection](../lean/SchoofDivisionWeightedProjection.lean) | 8 | Guarded entry preserves rejected state. Charge tagged projection/free normalization and prove the accepted odd tagged value has no y factor and has the classical meaning. |
| [SchoofDivisionWeightedEntryCore](../lean/SchoofDivisionWeightedEntryCore.lean) | 3 | Complete accepted entry, including computed half, all eager free preparation and final normalization. No supplied successful initialization or cache operand certificate. |
| [SchoofDivisionWeightedPublicTagged](../lean/SchoofDivisionWeightedPublicTagged.lean) | 7 | Python fresh signed entry and one-time inverse/cubic preparation; C# retained calls and separately charged original signed constructor inputs. Rejection reaches no inner preparation. |
| [SchoofDivisionWeightedPublicFree](../lean/SchoofDivisionWeightedPublicFree.lean) | 6 | Both complete public free entries, fresh seeds on every call, raw Python reductions inside the guard, and C# constructor reduction even when the later call rejects. |
| [SchoofWeightedReportSequence](../lean/SchoofWeightedReportSequence.lean) | 2 | Sequential public calls can project a different result type while preserving the cached values. Prove accumulated result/state and additive public fees on every reached valid state. |
| [SchoofDivisionWeightedSession](../lean/SchoofDivisionWeightedSession.lean) | 2 | Specialize retained weighted sessions to the actual tagged recurrence, with exact erasure and discharged local/cache premises. |
| [SchoofDivisionWeightedPublicSession](../lean/SchoofDivisionWeightedPublicSession.lean) | 3 | Actual sequential positive odd C# public calls preserve shared cache state and have complete session cost. Original signed constructor normalization is charged once. |
| [SchoofDivisionWeightedAgreement](../lean/SchoofDivisionWeightedAgreement.lean) | 9 | Weighted public results equal the existing manual algorithms, including rejection. Python/C# tagged/free results agree, the classical polynomial meaning is preserved, and Python fresh sessions sum the complete fresh-call costs. |

Each source has a matching `Audit...` file. New source/audit targets use
**2048 MiB**. The combined axiom audit permits only the existing standard
Lean dependencies `propext`, `Quot.sound` and `Classical.choice`.

## What the bounds include

Let `K` bound cache-key bit lengths, `U` be the fully derived local
assembly budget, and `I` the initial number of retained keys. For a root
`n`, put `w = bitlength(n)+1`. The private memo bound is

```text
9*w*U
+ (63*w+1)*retrievalFactor*((I+9*w)*((2*K+1)^2+2)+1)
+ 9*w*(K+2).
```

The factor is two only for Python's division-free membership followed
by hit retrieval; a miss is scanned once. This overestimates the actual
hit/miss mix without dropping a read. The factor is one for tagged calls
and C# free calls. Explicit seed keys remain in the free initial state,
including roots below four.

For a retained tagged session, replace `w` by the sum of those weights
over the **actual supplied list**, and replace `63*w+1` by
`63*sumWeights+list.length`. Add each actual public guard and tagged
projection, plus the single constructor input normalization. Python
starts fresh per public call, so its session theorem sums the individual
fresh-entry budgets instead.

The local `U` includes raw base expressions, all normalized polynomial
products/differences, reached conditional cubic products, full checked
cubic division and inverses, and conservative index/control work. The
free public budget additionally includes both prepared-factor products,
all five eager seeds and final normalization. Detailed component formulas
are in [the local arithmetic map](SCHOOF_DIVISION_NODE_WORK.md).

These are conservative elementary arithmetic charges. They are not an
exact count of machine instructions or a proof of a native hash-table,
allocator, compiler, ABI or wall-clock implementation. The explicitly
proved cache reference uses linear scans; native maps retain their
efficient implementations.

The generic evaluator records its own failed prefixes. Native parent
arithmetic can interleave with recursive children, whereas the formal
assembly collects child values first. For the proved prime-field domain,
every generated child and assembly succeeds. Polynomial operations are
stateless, so grouping native primitive work by its active miss preserves
the returned arrays, cache-read/insert order and additive work. There is
no claim that arbitrary out-of-domain native internal failures have the
same partial arithmetic trace. Public signed/field rejection is covered
exactly and performs no inner work.

## Native evidence and reproduction

```text
python scripts/check_schoof_weighted_division_work.py
python scripts/check_mathematical_proofs.py --refresh
python -m pytest tests/test_mathematical_configuration.py -q
```

The source-only offline C# harness and Python manual-cache instrumentation
pass **360 calls per language**, including **96 public rejection cases
per language**, **12 retained sessions** and two small-field rejection
sessions. The accepted matrix checks **2,736 cache misses** and **12,156
cache reads**, with signed inputs through 133 bits, fields through 127
bits and roots through 31. Characteristic-divisible roots, repeated roots,
zero coefficients and negative large constructor inputs are included.

Primitive input/output arrays are checked against independent manual
convolution, division and inverse models. The cache event stream is
checked against the source dependency schedule, with no duplicate insert
and the actual retained-key count at each prefix. Every call and retained
session satisfies the corresponding complete weighted budget. Rejected
calls produce no primitive/cache events; C# constructor reductions remain
charged separately. The production arithmetic implementations are unchanged.

See [the native receipt](benchmarks/schoof-weighted-division-work-checks.json)
and [the exact proof receipt](benchmarks/schoof-weighted-division-work-proofs.json).
The earlier local-only receipt retains its historical scope; this receipt
supplies the subsequent full memo/public-entry composition.

## Next mathematical work

1. **A6d.2:** compose curve operations, split/retry work, CRT and the actual
   controller/fallback lifecycle with complete coefficient-work bounds.
2. **A6e:** bound actual auxiliary-prime search and selected degrees by
   field bit size, and separate proved classical bounds from heuristic
   SEA speed claims.

Neither remaining exit is a protocol or cryptographic recovery task.
