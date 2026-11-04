# Vélu validation arithmetic

Source checkpoint: **2026-11-04**. The **complete public Vélu helper and
separate parent target comparison are proved** in **70 endpoints across
nine modules**. All sources have zero diagnostics; the exact-name axiom
audit uses standard axioms only, **2048 MiB**, **Lean 4.35.0-rc3**. This
includes the preceding 15 row-program endpoints. The
[source receipt](benchmarks/sea-velu-validation-source-checkpoint.json)
pins the sources, endpoint names, axiom sets and direct compiler results.
The [registered publication](benchmarks/sea-velu-validation-proofs.json)
passes the combined **8,573-endpoint** freshness/axiom audit, preserving all
8,503 preceding names and axiom sets. It pins 3,473 local modules and 3,480
main source/configuration files, refreshes all 85 focused receipts, and
passes 22 configuration tests and owned lint. The 568-endpoint coefficient
query stays at 2048 MiB; no new memory exception is needed.

The helper now includes the actual short-circuit field-size, length and
normalized-leading-coefficient guards; rejected prefixes retain their work.
Its conditional top-three coefficient reads cover degrees one and two,
derive safe indices and canonical values, and build the input frame from
the original array. Signed curve parameters, coefficient bit bounds,
modulus and array length determine the complete cost; neither successful
execution nor a bound on an intermediate result is a caller premise.

The 39-instruction arithmetic schedule has five reductions and 45 shared
register values. A finite equation certificate preserves expression
sharing. Its output is exactly the integer Newton/Vélu target, with
canonical representatives and literal Python/C# integer-triple equality.
Casting to the field gives the previously proved polynomial/Newton target.
The existing root-sum and cyclic-kernel geometry supply its mathematical
interpretation; no new hypothesis about a successful arithmetic run is used.

The parent comparison first evaluates this helper, then eagerly reduces
all three proposed coordinates, then compares the triples with early exit
at a mismatch. The proof pays all three reductions even when the first
coordinate differs. It proves the exact acceptance condition, host equality
and equality to the field target on acceptance. A rejected helper never
executes proposed-coordinate normalization.

| Module | Checked endpoints |
| --- | ---: |
| `SEAVeluRowPrograms` | 11 |
| `SEAVeluRowMeaning` | 4 |
| `SEAVeluHeadWork` | 8 |
| `SEAVeluPreparedWork` | 7 |
| `SEAVeluPreparedMeaning` | 8 |
| `SEAVeluHeaderWork` | 6 |
| `SEAVeluValidationWork` | 10 |
| `SEAVeluTargetNormalize` | 8 |
| `SEAVeluTargetCheck` | 8 |

**Remaining in 3d.1:** derivative/cubic gcds, two independent Bézout
certificates and fresh division-polynomial membership. Then close signed
Frobenius/scalar scans, eager recursive component splits, the checked
eigenvalue wrapper and the whole Elkies attempt in the
[ordered queue](PURE_MATH_NEXT.md). Neither parent validation nor full
Elkies/SEA costs are closed by this helper result.

These are mathematical algorithm models. No literal AST/compiler/library,
allocator, wall-clock or new native-execution claim is made. All permanent
individual audit files retain their exact names. The temporary aggregate
query source was removed after checking; its log hash remains in the receipt.
