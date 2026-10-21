# Attributed elliptic-curve proof sources

This directory retains the 423-module dependency closure of TauCeti's
general multiplication/division-polynomial, separability, torsion,
Frobenius, Hasse, ordinary/supersingular and Velu quotient/descent theorems,
at commit
`71d0c01b9c4dbbe7b85d80cda75b30e1d44a8afb` of
[TauCeti](https://github.com/TauCetiProject/TauCeti).

Original author/copyright notices are preserved. Four Mathlib compatibility
adaptations carry prominent local notices and exact diffs in
[UPSTREAM_PATCHES.json](UPSTREAM_PATCHES.json). The other sources are unchanged. The
[Apache-2.0 license](LICENSE) applies. [UPSTREAM.json](UPSTREAM.json) records
every source hash, the scope, and both upstream/local Mathlib revisions.

All 423 mathematical source modules compiled in isolation against the project's
existing Lean 4.35.0-rc3 and Mathlib, using a 2 GiB compiler cap. Seven core
theorems and twenty-three Cryptopals bridge theorems passed standard-axiom audits.
All 423 modules now also pass ordinary Lake integration. The canonical
Cryptopals source counter and four closed published result theorems pass
normal builds and the combined 453-dependency standard-axiom audit (which
also includes 102 general SEA lemmas: signed eigenvalues, kernel
factors, companion reduction, uniform projective orbits, exact order tests,
equal factor degrees, signed matching, ordinary geometry, cyclic quotients/
descent, whole-kernel identification, signed Frobenius, and eta norm/Newton/phase algebra). Ten additional upstream
geometric interfaces are also included.
Two further results kernel-evaluate the published-field prime selector;
the list and product occur only as postconditions. This is a
mathematical source-model result; literal host refinement, full bit-cost
accounting and published runtime validation remain separate gates.

The bridges are [SchoofDivisionRoots.lean](../SchoofDivisionRoots.lean),
[SchoofGeneralTorsion.lean](../SchoofGeneralTorsion.lean), and
[SchoofGeneralFrobenius.lean](../SchoofGeneralFrobenius.lean). The latter
uses the actual curve cardinality defect as the trace and identifies the
geometric Frobenius with our coordinate-power homomorphism.
[SchoofPrimeResidue.lean](../SchoofPrimeResidue.lean) and
[SchoofGeneralSource.lean](../SchoofGeneralSource.lean) compose actual manual
coefficient generation, source recovery and CRT for a sufficiently wide
prime prefix. Their ordinary project gates have passed.
The exact bounded selector and automatic counter are in
[SchoofPrimeSearch.lean](../SchoofPrimeSearch.lean),
[SchoofAuxiliaryPrefix.lean](../SchoofAuxiliaryPrefix.lean), and
[SchoofAutomaticSource.lean](../SchoofAutomaticSource.lean), including a
theorem that the Python/C# source models return the same cardinality.
The canonical interface closes the algebraic extension internally.
[SchoofPublishedSource.lean](../SchoofPublishedSource.lean) proves all four
published results without an answer-bearing input or a supplied geometric
field. Its isolated four-theorem audit passes at 2304 MiB.
The typed-prefix compiler has a measured 2304 MiB exception (about 2059 MiB
observed working set); the published instance compiler and combined audit
also use 2304 MiB after 2048 MiB failures. The 423 foundation modules and
most general source modules compile at 2048 MiB; the combined kernel/quotient bridge uses the measured exception
described below. Compiler limits do
not cap total Windows memory.
The Python/C# algorithms remain manual.

Project integration is checked by:

```text
cd lean
lake build AuditSet8SchoofGeneralMath
lake build AuditSet8SchoofGeneralSource
lake build AuditSet8SchoofAutomaticSource
lake build AuditSet8SchoofPublishedSource
lake build AuditSet8SEAElkiesEigenvalue
lake build AuditSet8SEAElkiesKernel
lake build AuditSet8SEAAtkinCompanion
lake build AuditSet8SEAAtkinMatching
lake build AuditSet8SEAOrdinaryTrace
lake build AuditSet8SchoofPublishedPrefix
lake build AuditSet8SEAAtkinProjective
lake build AuditSet8SEAAtkinOrder
lake build AuditSet8SEAAtkinFactorDegree
lake build AuditSet8SEAOrdinaryGeometry
lake build AuditSet8SEAElkiesQuotient
lake build AuditSet8SEAEtaNewton
lake build AuditSet8SEAEtaPhase
lake build AuditSet8SEAElkiesCyclicKernel
lake build AuditSet8SEAElkiesKernelIdentification
lake build AuditSet8SEAElkiesNormalizedQuotient
lake build AuditSet8SEAElkiesSignedKernel
cd ..
python scripts/check_schoof_source_proofs.py --memory-mib 2304
```

When updating or extending this subset, retain attribution, update the
snapshot and exact hashes, compile against the pinned local Mathlib, and
audit the consuming theorems' axiom dependencies and hypotheses. The larger
isolated experiment under `outputs/research/tauceti` retains its compatibility
evidence. Each library owns exactly one module using `roots = []` and an
exact `globs` entry. The new libraries have a topological `needs` chain:
ordinary validation uses one compiler at a time without hundreds of Lake
startups. Preserve unique ownership to avoid parent-prefix build cycles.


The geometry extension adds 42 unchanged sources from the same commit.
[SEAOrdinaryGeometry.lean](../SEAOrdinaryGeometry.lean) proves the actual
trace witness establishes geometric ordinary reduction and commuting
endomorphisms. [SEAElkiesQuotient.lean](../SEAElkiesQuotient.lean) constructs
separable cyclic quotients and proves finite-extension Frobenius/Galois
stability and base-field descent. The 22-result isolated geometry gate is
recorded in [sea-geometry-isolated.json](../../docs/benchmarks/sea-geometry-isolated.json).
It does not identify our eta derivative/series coefficients with the
normalized quotient coefficients. The kernel/quotient compiler needs
2304 MiB after a measured 2048 MiB failure; the 42 foundations and ordinary
bridge compile at 2048 MiB. The existing four compatibility patches and
all previously adopted source bytes are unchanged.

The whole-kernel extension adds 41 consuming results, with no changes to
the 423 attributed sources. Exact polynomial/kernel identification,
division-polynomial divisibility, normalized coordinate constants and
signed Frobenius completeness pass. The eta derivative target coefficients,
Weierstrass-series identity and literal source refinement remain open.
See [the isolated evidence](../../docs/benchmarks/sea-cyclic-kernel-isolated.json).
The normalized quotient uses the 2304 MiB geometry allowance; the signed
kernel also needs 2304 MiB after a measured 2048 MiB heap failure. The two
other new modules compile at 2048 MiB. Compiler limits and observed Windows
working-set/private-commit measurements are recorded separately.
