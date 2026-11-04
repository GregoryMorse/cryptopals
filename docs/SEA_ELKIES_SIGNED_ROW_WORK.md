# Complete signed scalar row

Source checkpoint: **2026-11-04**. Subgate **A6d.2e.3d.2c is source-closed**
in **40 endpoints across six modules**. Every source has zero diagnostics,
and the complete exact-name axiom inspection passes at **2048 MiB**, using
**Lean 4.35.0-rc3** and standard axioms only. The [source receipt](benchmarks/sea-elkies-signed-row-source-checkpoint.json)
pins all sources/audits, compiler results, theorem names and axiom sets.
The preceding 67 preparation and 40 kernel endpoints retain their source
pins. Combined registration is pending; the registered combined audit
remains **8,691 endpoints**.

The [complete half scan](SEA_ELKIES_HALF_SCAN_WORK.md) is now separately
source-closed in 49 endpoints, including full fresh-entry costs and signed
eigenvalue/actual-trace meaning. The [eager recursive split package](SEA_ELKIES_EAGER_RETRY_WORK.md)
is now source-closed in 76 endpoints at 2 GiB. Next is **3d.4**, the checked
wrapper, followed by complete Elkies/SEA costs.

## Executed source order

For scalar k, auxiliary level ell, current point C, Frobenius point F and
the existing ordered match history, the program executes:

1. Evaluate the original full kernel at C and perform the literal closure
   comparison. Rejection returns `None` immediately.
2. Compare F with C. If true, append k.
3. Negate **only C's ordinate**, preserving X and Z.
4. Compare F with that opposite point, including when the first comparison
   was true. If true, compute ell−k and append it.
5. Return the updated history to the separately verified scan controller.

Both comparisons reuse the proved host-policy programs, including both
initial Z queries before the infinity decision and the actual reached
coordinate branches. Canonical bounded opposite coordinates are derived
from the source negation. Negation preserves the complete runtime state
while retaining its full arithmetic fee.

Each reached append has a safe list-capacity/copy envelope. Its label
copy/index bounds come from the incoming history length and label bit
bound. The negative subtraction is charged only on a true second result.
No early ambiguity or no-match decision is inserted: a completed row can
add zero, one or two labels, and the full scan's unique-match guard remains
a separate obligation.

## Rejected and split prefixes

Closure rejection preserves the reached kernel/comparison work and state,
skips both point comparisons, and leaves the certified-unit cache exactly
unchanged. A positive comparison splitting preserves that partial
comparison's state and work and reaches no append or negation.

If the negative comparison splits, the report retains the positive
comparison, its reached append, ordinate negation and the partial negative
comparison. The exact prefix theorem includes their actual fees and bind
charges, including a positive append made before the exception. Every
returned error identifies an actual coordinate whose uncached zero query
is `none`; the later split constructor must process that value.

## Complete cost and cache bounds

A legal source row has `0 < k` and `2*k < ell`, proved equivalent to its
positive half-scan domain. These inequalities derive both signed-label
ranges, their ordering and their bit bounds. The incoming history consists
of labels in `1..ell−1`; the row preserves this invariant and its order.
The empty initial history and later iteration will supply this invariant
throughout the scan.

The arithmetic bound depends on the actual component context, the original
full kernel, ell and the original incoming history. History copy bounds use
its length and `ell.size`; the raw kernel cost is the preceding complete
kernel budget and remains independent of child-modulus degree.

Each point comparison reaches at most four certified zero queries. With N
incoming unit-cache entries, the complete row proves:

- the full arithmetic/unit-cache invariant is preserved;
- the outgoing cache has at most N+8 entries;
- `work + potential(out) ≤ arithmeticBudget + 8·queryBudget(N+8) + potential(in)`;
- closure rejection adds exactly zero cache entries.

The query/cache prices come from the actual zero-check, lookup, insertion
and arithmetic programs. They are not supplied callback prices. These
bounds cover rejection and either split, without assuming that any
comparison or the row succeeds. The following point advance has its own
query/cost bound and is not included in this row.

## Returned meaning

Successful rows have explicit positive and negative Boolean witnesses.
Their ordered output is exactly

`history ++ (if positive then [k] else []) ++ (if negative then [ell−k] else [])`.

The exact length increment is therefore zero, one or two, and every output
label remains strictly between zero and ell. A successful row witnesses
successful **both-sign** comparisons; a first match cannot bypass the
second comparison. `None` is characterized by failed literal closure, and
comparison errors remain explicit split outcomes.

At every compatible component-modulus root over **every field extension**,
and for either valid ordinate sign, the Boolean witnesses agree with the
actual projective equality of F with C and with `(X,−Y,Z)`. Equality uses a
decidable-equality instance, available classically for every field.
These comparison statements include infinity cases. Affine-root inference
from accepted closure separately retains the explicit nonzero-Z condition;
the later scalar/torsion geometry must derive that condition where needed.

| Module | Checked endpoints |
| --- | ---: |
| `SEAElkiesSignedMatchesWork` | 9 |
| `SEAElkiesSignedOppositeWork` | 4 |
| `SEAElkiesSignedNegativeWork` | 3 |
| `SEAElkiesSignedComparisonsWork` | 8 |
| `SEAElkiesSignedRowWork` | 10 |
| `SEAElkiesSignedRowMeaning` | 6 |
| **Total** | **40** |

Next prove exactly d rows and d−1 point advances, with no final advance;
derive zero/single/multiple-match behavior, signed residue uniqueness and
returned eigenvalue/trace meaning from the established membership and
prime-order theory. Then compose all recursive children, the checked
wrapper and the full Elkies attempt. See the [ordered queue](PURE_MATH_NEXT.md).

The five coarse mathematical gates remain open. These are mathematical
algorithm and bit-work proofs, with no literal AST/compiler, native
allocator or wall-clock claim. Protocol/recovery files were preserved.
Permanent individual audits retain all 40 names. The temporary aggregate
query was removed only after its exact hash was checked; the self-contained
receipt retains its evidence.
