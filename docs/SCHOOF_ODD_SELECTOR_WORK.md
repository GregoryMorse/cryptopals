# Actual odd-selector completion and work

Current status: **R8.3b is now source-closed** in the
[complete selector package](SCHOOF_SELECTORS_WORK.md). The dated component
boundary below is historical; its forty endpoints are reused unchanged.

Checkpoint: 2026-11-14. **Forty new endpoints in ten modules are checked**
with zero-diagnostic source checks and a fresh literal exact-name
standard-axiom query at **2048 MiB**. Sources are committed in `55372a86`.
See [the source receipt](benchmarks/schoof-odd-selector-source-checkpoint.json).
This is a checked **component of R8.3b**, whose full exit remains open.

## Mathematical contract

The report follows the odd selector's actual fuel and width guards, starts
with cursor two and modulus one, and calls the bounded next-auxiliary
routine at every reached step. That routine finds the actual least prime
above the cursor, skips the characteristic if reached, and retains every
candidate test and both searches. A caller does not provide a prime list.

For a natural field parameter `p >= 5`, target `B` and cutoff `L`, sufficient
permitted-prime product at `L` gives these checked results:

- The actual selector returns a strictly increasing, duplicate-free list
  of primes different from `p`, with exact product equal to its returned
  modulus and coprimality at every append.
- The returned modulus is strictly greater than `2*B`, including the
  post-fuel width test. The emitted length is at most `(2*B).size`.
- Every emitted prime and the final cursor are at most `L`. The running
  modulus is at most `1+2*B*L`, covering zero-target early return too.
- There are at most `emitted+1` raw prime searches overall. The extra
  characteristic search is charged once globally by a decreasing
  remaining-characteristic potential, rather than once per append.
- Actual tested-candidate count is at most `3*L*emitted`. Composite and
  characteristic tests are retained in the count and complete cost.
- The full mathematical arithmetic fee includes field/target guards,
  setup, each stop/fuel/counter check, bounded searches, append, modulus
  multiplication, counter increment and final output copy.

The finite price uses original target, cutoff and source capacity. It does
not use an observed successful execution or a favorable output length.
Completion and cost are separate contracts: the cost theorem also prices
invalid-field, checked-fuel-overflow and exhausted-loop outcomes under its
stated cutoff/representability premises.

The fixed-target public contract uses `L=65536+16*p.size` when `B<=4*p`.
The generic leaf contract uses
`L=65536+16*(max p (B+1)).size` for arbitrary natural `B`.
Both derive the source fuel bound from original inputs. C# additionally
requires `4*L<=Int32.MaxValue`; the fixed-target corollary supplies this
from `p.size<=33550335`. No primality hypothesis on `p` is needed for this
selector-only component. Curve callers retain their separate prime-field
and smoothness domains. Signed-target entry guards remain at the R8.4 join.

## Exact source map

| Module | Endpoints | Checked role |
| --- | ---: | --- |
| [SchoofSelectorPrimeProducts](../lean/SchoofSelectorPrimeProducts.lean) | 6 | Exact least-permitted-prime set/product transitions and cutoff cursor bounds. |
| [SchoofOddSelectorProgram](../lean/SchoofOddSelectorProgram.lean) | 2 | Source-shaped report, fuel/stop/search traversal, guards and complete fee definitions. |
| [SchoofOddSelectorDomain](../lean/SchoofOddSelectorDomain.lean) | 4 | Generated cursor/product/coprimality/overshoot invariant and actual next-step existence. |
| [SchoofOddSelectorMeaning](../lean/SchoofOddSelectorMeaning.lean) | 2 | Actual successful return, valid prefix, strict width and fuel-length bound. |
| [SchoofSelectorUniformPrices](../lean/SchoofSelectorUniformPrices.lean) | 9 | Uniform original-capacity bounds for reached comparisons, search and administration. |
| [SchoofOddSelectorWork](../lean/SchoofOddSelectorWork.lean) | 2 | Sum along the actual traversal and full entry cost, including unsuccessful outcomes. |
| [SchoofOddSelectorPublic](../lean/SchoofOddSelectorPublic.lean) | 6 | Fixed/generic original-input completion and prices; derived fuel representability. |
| [SchoofSelectorSearchPotential](../lean/SchoofSelectorSearchPotential.lean) | 1 | Global once-only characteristic-skip search accounting. |
| [SchoofOddSelectorCounters](../lean/SchoofOddSelectorCounters.lean) | 2 | Actual traversal search/test accumulation. |
| [SchoofSelectorPrefixFacts](../lean/SchoofSelectorPrefixFacts.lean) | 6 | Ordering, uniqueness, prime/characteristic facts and public search/test counts. |

## Evidence and remaining boundary

Lean is **4.35.0-rc3**. All ten sources and the forty-name query pass at
2048 MiB. Seventeen unchanged prerequisite sources match the earlier
next-prime and prime-product receipts; they were not rebuilt for this
component. Query import artifacts are pinned before/after the fresh query.
The receipt retains failed development attempts separately from successful
checks. Compiler seconds do not measure active proof-development time.

No native arithmetic changed. The existing 2,118 next-prime and 35
skip-selector fixtures per host are reused only after their complete
source/checker closure matches. These are leaf fixtures, not a fresh
whole-selector or classical-entry run. All six delegated hashes match.

**R8.3b remains open** for the classical leading-two policy, its final
unused raw next-prime call, typed `Auxiliary`/`PrimeReady` conversion and
the complete maximum-tested-prime public interface. R8.4 must expose and
check explicit manual-search/manual-root original-entry routes in both
hosts, preserving the current probable-prime references, then join the
selector to both counters. Neither this component nor the R8.2 leaf proof
establishes the old unbounded probable-prime helper's behavior.

R8 now has **120 checked component endpoints in 24 modules**; this is not
a fresh combined 120-name audit. The published combined baseline stays
**8,691** pending R11. Follow [the full remaining plan](PURE_MATH_ROUNDS.md).
