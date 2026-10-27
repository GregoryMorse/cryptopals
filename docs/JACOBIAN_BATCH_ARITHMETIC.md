# Zero-aware batch inversion and Jacobian decoding

Checkpoint: 2026-10-26. This closes mathematical subgates **M15a and M15b**
with **46 exact endpoints** in four modules. Every new source compiles
without diagnostics under Lean 4.35.0-rc3 with `-M 2048`.
The combined audit passes **5,630 exact endpoints** over **2,205 local
modules**, with all **2,212 pinned inputs** current. Only `propext`,
`Quot.sound` and `Classical.choice` occur. Each new source/audit target
and exact query use `-M 2048`; retained dependency caps are unchanged.

See [the exact M15a/b receipt](benchmarks/jacobian-batch-arithmetic-proofs.json)
and [the combined receipt](benchmarks/mathematics-first-proofs.json).

The subsequent [24-endpoint M15c gate](JACOBIAN_GROUP_ARITHMETIC.md) now
closes the mixed updates and repeated-add window composition too.

## Exact proof map

| Module | Endpoints | Result |
| --- | ---: | --- |
| `ZeroAwareBatchInverse` | 17 | Compute prefixes before advancing the product, skip zeros, invert once and traverse the stored entries in reverse. Every prefix and the final product are nonzero, and the computed output is exactly the elementwise inverse list with zeros retained. Empty, all-zero, repeated and interspersed-zero inputs are included. |
| `ZeroAwareBatchInverseWork` | 7 | Instrument the actual same passes. Returned values refine the original program, with exactly `2*n` arithmetic-pass visits, `3*k` field products for `k` nonzero entries, and one inversion. |
| `IntegerBatchInverse` | 11 | Reduced integer forward/reverse updates refine the field passes for canonical denominators. The actual manual Euclidean inverse succeeds on the computed product, without a supplied success certificate. The returned natural list equals the field inverse values and is canonical. |
| `JacobianBatchDecode` | 11 | Compute the inverse list, then decode ordered affine or shifted/scaled coordinates. The complete programs preserve list lengths, order, canonical outputs and infinity markers, and match the projective specifications. No on-curve premise or supplied inverse list is needed. |

## Prefix and reverse invariants

For a list `z[0], ..., z[n-1]`, the first pass stores the running product
*before* each entry. It multiplies that product by an entry only when the
entry is nonzero. In a field, every stored prefix and the final product
are therefore nonzero, including the empty and all-zero cases, whose
product is one.

The reverse-pass theorem is stronger than final-output correctness. For
any nonzero initial product `a`, after processing the prefixes generated
from that product, it returns accumulator `a^-1` and the exact inverse
list prepended to any existing output suffix. The two identities for a
nonzero entry `z` and prefix `a` are

```text
(a*z)^-1 * a = z^-1
(a*z)^-1 * z = a^-1.
```

A zero entry leaves the accumulator unchanged and retains zero at the
same output position. The proof follows the computed passes; it receives
no prefix array, completed trace or successful inverse as an input.

## Reduced integer route and decoders

For a certified prime `p`, integer denominators satisfy `0 <= z < p`.
This domain is explicit: treating a raw nonzero multiple of `p` as a
nonzero field denominator would invalidate the skipped-zero test.
The reusable host helpers check the canonical range. Every reduced
multiplication has its exact field meaning. The single inversion uses the
already-proved handwritten extended-Euclid program; nonzero-product
correctness discharges its success premise internally.

Affine decoding uses the computed inverse to return

```text
Z = 0: infinity
Z != 0: (X/Z^2, Y/Z^3).
```

The shifted/scaled x decoder returns zero at infinity and otherwise
`scale*(X/Z^2) - shift`, reduced modulo `p`. In particular, infinity is
not accidentally translated to `-shift`. These identities apply to
arbitrary natural `X,Y` and canonical `Z`; no curve-membership premise is
needed to prove a coordinate decoder. The exact inverse-list length
discharges the zip/index alignment requirement, rather than assuming it.

The work counts concern field multiplication, the one inversion call and
arithmetic-pass visits. They do not count list storage/reversal, array
allocation or the bit complexity inside the inversion. The earlier
[manual inverse work proof](AFFINE_ARITHMETIC_WORK.md) remains available
for later composition.

## Reusable host arithmetic and checks

The arithmetic helpers now live in
`Python/Set8/jacobian_batch.py` and `CSharp/Set8/JacobianBatch.cs`.
Python exposes native-inverse and manual-Euclid routes. C# uses manual
Euclid. Existing Python arithmetic wrappers and C#'s affine-batch wrapper
delegate to these helpers. No protocol caller is executed by the checker.
The subsequent M15c extraction also routes the C# window builder and
former inlined decoder through these shared arithmetic helpers. This
M15a/b receipt continues to certify the batch algorithm and decoders.

Run `python scripts/check_jacobian_batch_routes.py`. The pinned
[host receipt](benchmarks/jacobian-batch-host-routes.json) passes:

- 3,862 batches containing 17,360 entries in Python and C#.
- Every list of length zero through four over the fields of size 2, 3,
  5 and 7, plus longer mixed/zero/repeated batches over 11, 17, 97 and
  the published 128-bit prime field.
- Independent per-entry modular inverses and direct coordinate formulas,
  including zero scale, negative scale/shift and shifted infinity.
- Python manual execution with native `pow` disabled. Instrumentation
  records exactly one Euclid call per inverse or decoder batch, including
  empty and all-zero batches: 11,586 calls across the three operations.
- Canonical-denominator and modulus guards, published Python wrapper
  agreement, and C# compilation with no warnings or errors.

The existing independent affine-versus-batched-walk regression also passes
after the extraction. These are finite runtime checks alongside the
universal mathematical proofs.

## Remaining boundary

**M15c is now closed separately:** the actual reduced mixed updates
and complete repeated-add windows compose with these decoders. See
[the group proof map](JACOBIAN_GROUP_ARITHMETIC.md). Coordinate decoding
alone is still not a group-validity theorem; the separate bridge supplies it.
The wider mixed parent rows also retain candidate, predicate and protocol
composition. No oracle, cryptographic distribution or recovery claim is
added by this arithmetic-only gate.
